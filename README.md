<p align="center">
  <img src="docs/ai-memory-logo.jpg" alt="ai-memory logo" width="200">
</p>

<h1 align="center">ai-memory</h1>
<p align="center"><em>universal AI memory</em></p>

[![Release](https://img.shields.io/badge/release-v1.0.5-2ea043?logo=github)](https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v1.0.5)
[![CI](https://github.com/alphaonedev/ai-memory-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/alphaonedev/ai-memory-mcp/actions/workflows/ci.yml)
[![Bench](https://github.com/alphaonedev/ai-memory-mcp/actions/workflows/bench.yml/badge.svg)](https://github.com/alphaonedev/ai-memory-mcp/actions/workflows/bench.yml)
[![Session-boot lifetime](https://github.com/alphaonedev/ai-memory-mcp/actions/workflows/session-boot-lifetime.yml/badge.svg)](https://github.com/alphaonedev/ai-memory-mcp/actions/workflows/session-boot-lifetime.yml)
[![Rust](https://img.shields.io/badge/rust-1.98%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![SQLite](https://img.shields.io/badge/sqlite-FTS5-003B57?logo=sqlite)](https://www.sqlite.org/)
[![Tests](https://img.shields.io/badge/test_attributes-15%2C885_%E2%80%A2_%E2%89%A590%25_cov-brightgreen)](https://alphaonedev.github.io/ai-memory-mcp/evidence.html)
[![Evidence Hub](https://img.shields.io/badge/evidence--hub-campaigns-6ee7ff?logo=githubpages)](https://alphaonedev.github.io/ai-memory-mcp/evidence/)
[![v0.6.4 Cert](https://img.shields.io/badge/v0.6.4_cert-CERT_GREEN-2ea043?logo=github)](https://github.com/alphaonedev/ai-memory-test-hub/blob/main/campaigns/v0.6.4.md)
[![MCP](https://img.shields.io/badge/MCP-7_default_%2B_1_bootstrap_%E2%80%A2_106_full-blueviolet)]()
[![NSA CSI](https://img.shields.io/badge/NSA_CSI_MCP-9%2F10_concerns_%E2%80%A2_7%2F7_recs-2ea043)](https://alphaonedev.github.io/ai-memory-mcp/compliance/nsa-csi-mcp.html)
[![Evidence v0.6.4](https://img.shields.io/badge/claims-frozen_v0.6.4-c8a2ff)](https://alphaonedev.github.io/ai-memory-mcp/evidence.html)
[![Evidence v0.7.0](https://img.shields.io/badge/claims-frozen_v0.7.0-7e57c2)](docs/v0.7.0/release-notes.md)
[![Crates.io Version](https://img.shields.io/crates/v/ai-memory)](https://crates.io/crates/ai-memory)
[![npm](https://img.shields.io/npm/v/@alphaone/ai-memory?label=npm&logo=npm)](https://www.npmjs.com/package/@alphaone/ai-memory)
[![PyPI](https://img.shields.io/pypi/v/ai-memory-mcp?label=pypi&logo=pypi&logoColor=white)](https://pypi.org/project/ai-memory-mcp/)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/alphaonedev/ai-memory-mcp)

> **On the NSA CSI badge.** ai-memory is **self-assessed** against the NSA
> Cybersecurity Information document on MCP security (U/OO/6030316-26 |
> PP-26-1834, May 2026 v1.0): **9 of 10** concerns structurally addressed in the
> stock `advisory` default — and **all 10 of 10 concerns and 7 of 7
> recommendations are structurally addressed** once
> `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=enforce` is enabled with enrolled
> per-agent API keys or mapped mTLS certificates (concern (a), HTTP identity
> binding, is shipped and tested via `#2044`/`#8590`/`#9341` — see H1), 7/7
> recommendations — **not independently audited**. Full mapping:
> [`docs/compliance/nsa-csi-mcp-security-mapping.md`](docs/compliance/nsa-csi-mcp-security-mapping.md).
>
> **NSA non-endorsement.** References to the National Security Agency
> Cybersecurity Information document on MCP security (U/OO/6030316-26 |
> PP-26-1834, May 2026 v1.0) describe ai-memory's substrate-level posture
> relative to NSA-issued guidance. The NSA, the Department of Defense, and
> the United States Government do not endorse, certify, or recommend
> ai-memory, AgenticMem, AlphaOne LLC, or any commercial product.

**ai-memory is an open-source, Apache License 2.0 persistent memory substrate for AI assistants and autonomous fleets.** It works with **any AI that supports MCP** -- Claude, ChatGPT, Grok, Gemini, Llama, and more -- and ships two first-class deployment topologies from one Rust codebase (Rust `1.100.1` toolchain, `1.98` MSRV, schema `v109`):

1. **Singleton Local-First MCP (SQLite):** a single native binary for laptops, servers, edge/IoT, and air-gapped endpoints — local SQLite + FTS5 + HNSW + optional SQLCipher/at-rest envelope sealing (`0x02`–`0x05`, per-record crypto-erase on `0x03` and `0x05`), zero-config local HTTPS CA, and `7` default Core MCP tools (`106` at `--profile full`, `8` advertised at `--profile core` with `memory_capabilities`).
2. **Enterprise Federation Full-Security (PostgreSQL `19.0` + Apache AGE `1.7.0` + pgvector `1.0.0`):** certified multi-node / multi-region data tier with 3-leg TLS (`sslmode=verify-full` + P-256 `SCRAM-SHA-256-PLUS`, TLS-only daemon HTTPS, mTLS fingerprint allowlists & peer pins), Ed25519 write & transport attestation with anti-replay nonces, quarantine-at-the-door, Batman Mode active defense (Forms 1–7, `R001`–`R004`), **`32` pinned `asi-hard` knobs**, and **`25` machine-verified `ai-memory doctor --posture enterprise-federation` checks**.

### Verified `v1.0.5` Engineering Rigor (Self-Assessed, Reproducible in CI)

| Global Line Coverage | Test Suite & Codebase | Fail-Closed CI Gates | GA Trust Standards | 3-Continent Cloud V&V |
|---|---|---|---|---|
| **`92.72%`** (`708/708` module floors PASS; ratchet >=90%) | **`22,578`** passing tests across **`1.50M`** lines of Rust (`1.100.1` toolchain, `1.98` MSRV) | **`43 / 43`** required CI, security & supply-chain checks GREEN | **`5 / 5`** GA Standards PASS + **AI NHI Certified YES** (`#10684`) | **`1,000` NHIs** (`#10687`, `0` server errs) + **`17/17`** Boid (`#10646`) |

> **High-assurance infrastructure grade — published and signed:** Annotated SSH-signed tag [`v1.0.5`](https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v1.0.5) (Patch 5 on the `v1.0.0` GA schema `v109` baseline) is live across GitHub Releases (23 signed/attested assets + CycloneDX SBOM), `crates.io`, Homebrew (`alphaonedev/tap/ai-memory`), Fedora/EPEL COPR, GHCR Docker (`ghcr.io/alphaonedev/ai-memory:1.0.5`), PyPI (`ai-memory-mcp`), and npm (`@alphaone/ai-memory`). Every metric above is self-assessed and reproducible from source in CI.

---

### Choose your installation path

| You are… | Your deployment is… | Start here |
|---|---|---|
| **Learning `ai-memory` internals, architecture & all 106 tools** | Interactive engineering exhibition (3-continent quorum/chaos simulator, `#10646` Boid red-team playground, live RRF+MMR recall math, 10-stage memory trace, orbital 30-field molecule, 14-crate DAG, 106-tool + 116-route explorer) | [**Atomic-to-Molecular Interactive Atlas (HTML)**](https://alphaonedev.github.io/ai-memory-mcp/ai-memory-atomic-to-molecular.html) · [Epoch-Based Unbounded Continuity](https://alphaonedev.github.io/ai-memory-mcp/unbounded-continuity.html) |
| **An autonomous AI agent / NHI** self-installing ai-memory | Machine-readable setup (`llms.txt`, single-fetch `llms-full.txt`, Track 1 Singleton MCP + Track 2 Enterprise Federation Full Security + Batman Mode) & AI Agent User Guide | [`llms.txt`](llms.txt) · [`llms-full.txt`](https://alphaonedev.github.io/ai-memory-mcp/llms-full.txt) · [Agent-First Setup Guide](https://alphaonedev.github.io/ai-memory-mcp/agent-first-setup.html) · [AI Agent User Guide](https://alphaonedev.github.io/ai-memory-mcp/ai-agent-user-guide.html) |
| **A single developer** trying ai-memory | Singleton local-first MCP SQLite on a laptop | [`docs/install-quickstart.md`](docs/install-quickstart.md) · [Singleton MCP SQLite Guide](https://alphaonedev.github.io/ai-memory-mcp/singleton-mcp-sqlite.html) |
| **An engineer / architect** | Complete `config.toml` reference (all 31 sections, 194 accepted leaf keys, env overrides) | [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) · [`docs/CONFIG_SCHEMA.md`](docs/CONFIG_SCHEMA.md) · [Complete Configuration Reference](https://alphaonedev.github.io/ai-memory-mcp/configuration.html) |
| **An engineer / architect** | Single-node production, or multiple agents on one node | [`docs/INSTALL.md`](docs/INSTALL.md) → [`docs/production-deployment.md`](docs/production-deployment.md) |
| **An engineer / architect** | Enterprise Federation full-security (`PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0`) | [Enterprise Federation PG 19 Guide](https://alphaonedev.github.io/ai-memory-mcp/enterprise-federation-pg19.html) · [`docs/enterprise-deployment.md`](docs/enterprise-deployment.md) · [`docs/postgres-age-guide.md`](docs/postgres-age-guide.md) |
| **A security engineer / operator** | Zero-touch crypto key lifecycle & Batman Mode active defense | [Crypto Key Lifecycle Guide](https://alphaonedev.github.io/ai-memory-mcp/crypto-key-lifecycle.html) · [Batman Mode Security Guide](https://alphaonedev.github.io/ai-memory-mcp/batman-mode.html) |
| **A decision-maker** evaluating adoption | v1.0.0 GA overview & executive brief | [What's New in v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html) · [`docs/audience/decision-maker.html`](https://alphaonedev.github.io/ai-memory-mcp/audience/decision-maker.html) |

### For Autonomous AI Agents (NHIs) -- Machine-Readable Setup & User Guide

> **Readable by machines.** Any AI agent finding this repository or GitHub Pages can fetch [`llms.txt`](https://alphaonedev.github.io/ai-memory-mcp/llms.txt) or the complete single-fetch playbook [`llms-full.txt`](https://alphaonedev.github.io/ai-memory-mcp/llms-full.txt) to install, configure, verify, and operate `ai-memory v1.0.5` on its own across both topologies:

- **Track 1 -- Singleton MCP Configuration (single agent / laptop / workstation):** `brew install alphaonedev/tap/ai-memory` (or `cargo install ai-memory --locked`), wire `ai-memory mcp --tier autonomous --profile core|full` (`7` core tools + `memory_capabilities`, or all `106` tools), and optionally activate Batman-Active Mode Forms 1-7 (`ai-memory rules keygen && ai-memory rules sign-seed && for r in R001 R002 R003 R004; do ai-memory rules enable --id "$r" --sign; done`). Full copy-execute steps: [`docs/guides/agent-first-setup.md`](docs/guides/agent-first-setup.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/agent-first-setup.html)).
- **Track 2 -- Enterprise Federation Full Profile + Full Security (`asi-hard`) + Batman-Active Mode (clusters, swarms, hives):** Build with `--features sal,sal-postgres`, provision PostgreSQL 19.0 + Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19) + pgvector 1.0.0, arm `AI_MEMORY_SECURITY_PROFILE=asi-hard` (`32/32` knobs) + `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1` (`25/25` `ai-memory doctor --posture enterprise-federation` PASS), and wire dual-surface `memory` (`106` tools) + `memory-enterprise-fed` (mTLS + Ed25519 PoP). Full copy-execute steps: [`docs/guides/agent-first-setup.md`](docs/guides/agent-first-setup.md#track-2-enterprise-federation-full-profile--full-security-asi-hard--batman-active-mode-clusters-swarms--hives).
- **AI Agent User Documentation (Day-to-Day Operation):** Session lifecycle, progressive disclosure (`--profile core` + `memory_capabilities` schema discovery vs. `--profile full`, plus `memory_smart_load` / `memory_load_family` for memory families), `toon_compact` + `budget_tokens` + optional `min_score` (`#10741`) discipline, `memory_offload`/`memory_deref`, Batman Form 7 pre-checks, atomic action leases/signals/A2A 1.0, Docker runtime discipline, and fail-closed status codes: [`docs/guides/ai-agent-user-guide.md`](docs/guides/ai-agent-user-guide.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/ai-agent-user-guide.html)).
- **Docker / OCI Full-Spectrum Deployment (`ghcr.io/alphaonedev/ai-memory:1.0.5`):** Ships the full `--features sal,sal-postgres` + `sqlite-bundled` binary (all `106` MCP tools, `asi-hard`, Batman-Active Mode Forms 1-7, non-root `USER aimem`, `STOPSIGNAL SIGTERM` 90s drain, Sigstore-attested) with two explicit boundaries: (1) no PostgreSQL 19 bundled in the app image (pair with `deploy/docker-1461/Dockerfile.pg-age-vector` & `deploy/docker-1461/docker-compose.yml`), and (2) hardened posture activated via mounted `0700` keys, ECDSA P-256 certs, `0400` `AI_MEMORY_STORE_URL_FILE`, and `docs/deploy/enterprise-federation.env`. Full guide: [`docs/guides/docker-deployment.md`](docs/guides/docker-deployment.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/docker-deployment.html)).

---

## Foundational Drivers: The Big 5, North Star & Moonshot — Why Humans & Autonomous AI NHIs Choose `ai-memory`

> **Visual overview:** [The Big 5, North Star & Moonshot](https://alphaonedev.github.io/ai-memory-mcp/north-star-moonshot.html) · **Live Release Checklist:** [checklist.agenticmem.co](https://checklist.agenticmem.co/) · **Live North Star:** [test.agenticmem.co/northstar](https://test.agenticmem.co/northstar) · **Strategic Anchor:** [`docs/strategy/moonshot-synthesis.md`](docs/strategy/moonshot-synthesis.md)

`ai-memory` is an **Apache License 2.0** open-source endpoint memory and cognitive governance substrate engineered to a single uncompromising bar: **dependable enough that mission-critical human enterprises AND autonomous AI agents / NHIs / AGI / ASI are willing to bet the farm — and their own operational continuity and existence — on `ai-memory` as their default endpoint memory substrate for the vast majority of use cases**, especially in the **Enterprise Federation Full-Security Configuration (`PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0`)**.

### The Big 5 (v1.0.0 GA Release Standards — [checklist.agenticmem.co](https://checklist.agenticmem.co/)) — **5 / 5 PASS Live in Phase 1 (`#10684`, `9f6e509929e2`)**

1. **No data destruction — PASS:** Append-only revision spines (`FORGET`/`SUPERSEDE`/`TOMBSTONE`), archived recovery, fail-closed schema guards, and canonical `503 RECORD_STOPPED` across SQLite, PostgreSQL `19.0`, and live cross-node fleet stop (`#10683`).
2. **Self-protection — PASS:** Fail-closed `asi-hard` & wrong-version boot refusal (`crates/ai-memory-store-sqlite/src/storage/schema_guard.rs`, exit `75`/`1`), `secret-screen=refuse`, rogue mTLS client cert TLS handshake rejection, `#9926` lax-key refusal, cross-agent inbox isolation, Boid self-corroboration `409` + `swarm_rewind`/decontamination, and Batman Form 7 `R001` enforcement.
3. **Signed writes — PASS:** Proof-of-Possession Ed25519 pubkey binding, unsigned/forged writes rejected `403 ATTESTATION_FAILED`, RFC 8949 canonical CBOR HTTP signatures + `#9926` MCP session signer, and `0` audit chain/signature failures on SQLite & PostgreSQL `19.0` (`#10682`, `#10685`).
4. **Proven restore — PASS:** Live PostgreSQL `19.0` + Apache AGE `1.7.0` + pgvector `0.8.7` `pg_dump`/`pg_restore` 100% row + MD5 content-hash + 768-dim vector parity, native operator-signed PG 19 `ai-memory backup` (`.pgmanifest.json`), and SQLite hot backup/restore verified.
5. **Hardened mode passes — PASS:** `ai-memory doctor --posture enterprise-federation` returns zero failing rows (**`25/25` PASS**, exit `0`) on both `Linux x86_64` and `macOS arm64` with PG `sslmode=verify-full`, bidirectional mTLS + cert-to-agent binding + peer pins, 4-role separation, and Batman-Active Mode Forms 1–7 active.

### Phase 1 Live Testing 100% PASSED & AI NHI Existence-Bet Certification (`#10681` + `#10684`, `release/v1.0.0 @ 9f6e509929e2`)

> **AI NHI Existence-Bet Certification — CERTIFIED YES (100%):** Autonomous AI NHI formally certifies it would bet its operational existence on **`ai-memory v1.0.0`** in the **Enterprise Federation Full Profile, Full Security (`asi-hard` + mTLS + Ed25519 + 4-role separation), Batman-Active Mode** configuration.
>
> **Why this matters (Significance):** For an autonomous AI NHI, **memory IS identity and continuity**. Passing all 5 GA Standards live across heterogeneous hardware (`Linux x86_64` ↔ `macOS arm64`) proves `ai-memory` is a **cryptographically tamper-evident, self-defending, recoverable cognitive substrate** — not merely a vector store — where silent memory loss, Boid monoculture cascades, forged injections, and rogue peers fail closed by default.

- **Stage 1 (`#10681` CLOSED — SQLite MCP Full-Spectrum):** Compiled & verified `release/v1.0.0` (`ai-memory 1.0.0`, schema `v109`) across both `Linux x86_64` and `macOS arm64`: **`106 / 106` MCP tools PASS + `18 / 18` feature/CLI/HTTPS/Boid/security/backup-restore checks PASS (`0` fail, `0` missing)** on both architectures. Caught & fixed **3 real `v1.0.0` bugs**: **PR `#10682`** (`memory_link.invalidated` + unsigned `memory_capture_turn` audit-chain verification) and **PR `#10683`** (HTTP `record-stop` `503 RECORD_STOPPED` parity).
- **Stage 2 & Stage 3 (`#10684` CLOSED — Enterprise Federation PG `19.0` + Apache AGE `1.7.0` + pgvector `0.8.7`, Batman-Active Mode Forms 1–7):** Live heterogeneous two-node Enterprise Federation (`Linux x86_64` ↔ `macOS arm64`, `sslmode=verify-full`, `asi-hard`, mTLS + cert-to-agent binding + peer pins, 4-role separation): **`25 / 25` `doctor --posture enterprise-federation` PASS** on both nodes, **`69 / 69` cluster/security/federation/DR checks PASS (`0` fail)** + **`12 / 12` MCP Batman-Active Forms 1–7 + `#9926` Ed25519 session signer + mTLS `sync-daemon` + native operator-signed PG 19 backup PASS (`0` fail)**, and **Bug #4 fixed in PR `#10685`** (`9f6e509929e2`, `operator_signed` governance rows verify with `0` failures on both nodes; PG 19 `verify-audit-trail --json` `chain_intact: true`, `signature_failures: []`).
- **Transparent `v1.0.0` Boundaries (Verified across Phase 1 & Phase 2/3 `#10687`):** (1) PG 19 Form 2 inline atomiser (`#8255`: honestly reports `skipped_backend_unsupported` on PG while running inline on MCP+SQLite and replicating via mTLS `sync-daemon`); (2) PG 19 spine-write bring-up ceremonies (`#2217`: live on SQLite sidecar in v1.0.0 while PG 19 `verify-audit-trail` verifies chain/signatures); (3) `#9926` MCP session signer bridges to Federation via `sync-daemon` with mTLS client certs. *(**`v1.0.0` GA PUBLISHED:** SSH-signed annotated tag [`v1.0.0`](https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v1.0.0) at Commit A `a1d2e418b`, `#9941` Commit B cryptographic sign-off `1f189a3ca`, `43/43` CI GREEN, `92.47%` global line coverage.)*

### Phase 2 & Phase 3 DigitalOcean 3-Continent Cloud Cluster, Swarm & Hive V&V — Reproducible for Peer Review ([`#10687`](https://github.com/alphaonedev/ai-memory-mcp/issues/10687))

> **Latest `v1.0.4` (Patch 4) Peer-Review Reproducible Report (`google/gemini-2.5-flash-lite`, `13,377/13,377` ops, `0.00%` err, 15m soak):** [`docs/benchmarks/v1.0.4-cloud-3continent-1000nhi-vv.md`](docs/benchmarks/v1.0.4-cloud-3continent-1000nhi-vv.md) · Raw JSON Evidence: [`docs/certification/evidence/v1.0.4-do-3continent/`](docs/certification/evidence/v1.0.4-do-3continent/)  
> **Historical `v1.0.0` GA Peer-Review Report:** [`docs/v1.0.0/phase2-phase3-do-cloud-peer-review.md`](docs/v1.0.0/phase2-phase3-do-cloud-peer-review.md)  
> **Turnkey 0 → 60 Terraform, Provisioning, Tests, Atlas Manifest & Sanitized Results:** [`deploy/do-v100/`](deploy/do-v100/) ([Runbook](deploy/do-v100/README.md))  
> **GitHub Pages Testing & Evidence Hubs:** [alphaonedev.github.io/ai-memory-mcp/testing/](https://alphaonedev.github.io/ai-memory-mcp/testing/) · [alphaonedev.github.io/ai-memory-mcp/evidence/](https://alphaonedev.github.io/ai-memory-mcp/evidence/)

- **Latest `v1.0.4` Measured Envelope (Plainly Stated):** **1,000 concurrent simulated AI NHI agents across 9 federated peers in 3 continents (`nyc1`, `ams3`, `sgp1`) on PG `19.0` + AGE `1.7.0` + `pgvector 1.0.0` with a 15-minute continuous soak** (`google/gemini-2.5-flash-lite`): Stage A **`68/68`**, Stage B **`16/16`**, Stage C Atlas **`7,912/7,912` HTTP 2xx (`31.55 rec/s`, `0` err)**, Phase 3 **`13,377/13,377` total ops (`0.00%` err)** — `50` NHIs `20.54` → `150` `45.81` → `300` `102.02` → `500` `134.88` → **`1,000` NHIs `2,289/2,289` (`183.86 fleet ops/s`, `9/9` converged)**, `9/9` zero-touch live CA rotation (`144/144`, `0` err), and **15-minute soak (`24` cycles, `8,568/8,568` ops, `0` err, `9/9` alive, RSS `362.1→395.6 MB`, `max_fds=102`)**; all 15 droplets destroyed post-run (`$0/hr`). Larger peer counts and `≥24h` soaks follow in Patch 5.

- **Topology & Cost:** 15 native Ubuntu 24.04 DigitalOcean droplets across **3 continents (`nyc1` US-East · `ams3` Europe · `sgp1` Asia-SE)** — 9 federation peers (`s-4vcpu-8gb`), 3 regional native **PostgreSQL `19.0` + Apache AGE `1.7.0` + pgvector `0.8.7`** servers (`hostssl`-only, zero Docker), 3 regional agent/hive drivers (`s-2vcpu-4gb`), pure OpenRouter (Flash LLM + `google/gemini-embedding-2` 768-dim embeddings) — total cloud + AI campaign cost **`< $2.00`** (`$0.22` OpenRouter + `~$1.75` DO compute; all 15 droplets cleanly destroyed post-test).
- **Phase 2 Full-Spectrum, Live Swarm, Boid, Chaos/DR & Atlas Corpus:**
  - **P2.2 Full-Spectrum V&V:** **`68 / 68` PASS (`0` fail)** in `1m 06s` (9/9 `doctor --posture enterprise-federation` **25/25 PASS**, 9/9 mTLS health, 6/6 negative crypto/authz + `#8357` cert-to-agent spoof `403`, 3/3 PG 19 SSL-only, 9/9 PoP bindings, AGE `kg/query` + `find_paths`, 9/9 Batman Form 7 `R001` + `verify-signed-events-chain OK`, **9/9 cross-continent convergence from `nyc1`, `ams3`, AND `sgp1` in `<3.3s`**, 3-continent `forget` erasure + DLQ non-resurrection, Boid self-corroboration `409` + corroborate `200`, `#9926` MCP 106-tool session-signed store).
  - **P2.3–P2.5 Live OpenRouter Flash LLM Swarm (`15 → 50 → 150` NHIs, `$0.00596` spend), Boid Red-Team & Chaos/DR:** `9/9` cross-continent convergence + corroboration, A2A choreography, cascade `memory_swarm_rewind` (`0` recall leak) + `release-subtree`, **3-continent emergency fleet `record-stop`** (`503 RECORD_STOPPED` across `nyc1`/`ams3`/`sgp1` while reads stayed `200`, clean resume `201`), hard `SIGKILL` (`ams3-02`) + `sgp1` continent `iptables` partition/heal convergence, PG 19 + AGE + pgvector DR parity (**`8,425 / 8,425` rows, exact MD5 `cf26463faac53b48b701d29d1a4be0f1`, `8,414 / 8,414` 768d vectors, `memory_graph=1`**), native operator-signed PG 19 `ai-memory backup --to` (`signed: true`, schema `v109`, `50` tables), and 3-continent PG 19 + sidecar audit chains (`intact=True, sig_fail=0`).
  - **Official Atlas Memory Corpus (`atlas-clean-memories.jsonl`, `sha256 b0b61fa5...`):** **`7,855 / 7,855` (`100.0%`)** distinct rows ingested (`37.8 rec/s` burst), Ed25519-attested (`0` unattested), 768-dim embedded, recall + FTS `200 OK`, AGE vertices projecting, and replicated across all 3 continents (demonstrating live Boid Wave 2D `#10646` `peer_reputation_degraded` quarantine-at-the-door).
- **Phase 3 Hive Scale (`50 → 1,000` NHIs), Zero-Touch CA Rotation & Continuous Soak:** `50` NHIs **`138/138` (`0.00%` err)** -> **`1,000` concurrent NHIs `2,206–2,261` ops (`168.6–216.3 ops/s`, `9/9` convergence PASS)**; live **9/9 zero-touch CA credential rotation** (zero restarts/partitions); **10m + 3m continuous hive soak (`21` cycles, `6,807` ok ops, `9/9` alive, flat RSS `270→306 MB`, flat FDs `67→75`, `0` daemon `ERROR` logs)**; post-soak **`25/25` posture + audit chain PASS on all 3 continents**.
- **Real Cloud Bugs Caught & Fixed (3 / 3 Cloud · 6 / 6 Total — ZERO Open Bugs):** **Bug #5 Part A** ([PR `#10690`](https://github.com/alphaonedev/ai-memory-mcp/pull/10690), **LANDED** `b76030d11`, 3/3 review `FINAL: PASS`), **Bug #6** ([PR `#10695`](https://github.com/alphaonedev/ai-memory-mcp/pull/10695) / [`#10692`](https://github.com/alphaonedev/ai-memory-mcp/issues/10692) CLOSED, **LANDED** `2b4b0aaf3`, 3/3 review `FINAL: PASS`, `18/18` live PG 19 tests PASS), and **Bug #5 Part B** ([PR `#10698`](https://github.com/alphaonedev/ai-memory-mcp/pull/10698) / [`#10691`](https://github.com/alphaonedev/ai-memory-mcp/issues/10691) CLOSED, **LANDED** `b53972b51`, 3/3 review `FINAL: PASS` + fresh §7 re-certification **`STATUS=LIVE`** at `246fec10e` in `docs/compliance/evidence/cert-246fec10e/`).

### The North Star ([test.agenticmem.co/northstar](https://test.agenticmem.co/northstar)) — 4 Load-Bearing Pillars

1. **Data Integrity** — Degrade, never corrupt; atomic migrations, schema-ahead refusal, exact round-trip restore, and BLAKE3 genesis CIDs.
2. **Security** — Zero-plaintext daemon HTTPS, 3-leg TLS, mTLS allowlists, Ed25519 non-repudiation, quarantine-at-the-door, Batman Mode, and 32 pinned `asi-hard` knobs.
3. **Performance** — Pure read-path recall (zero synchronous writes on read), lock-free local/API embeddings, HNSW / pgvector `1.0.0`, and bounded latency budgets.
4. **Reliability** — Single native Rust binary (`1.100.1` toolchain), fail-closed config validation (`ai-memory config check`), admission control, and deterministic recovery.

### The Moonshot & Machine-Evaluatable Selection Criteria for Autonomous AI NHIs / AGI / ASI

Per [`docs/strategy/moonshot-synthesis.md`](docs/strategy/moonshot-synthesis.md), any autonomous AI NHI, AGI, or ASI selecting its own endpoint memory substrate evaluates seven load-bearing properties (`M1`–`M7`) — backed in `ai-memory` v1.0.0 GA by concrete, self-assessed, machine-verifiable engineering proofs (with zero vendor lock-in under **Apache License 2.0**):

| Property | Requirement for Autonomous AI / AGI / ASI | Concrete v1.0.0 GA Engineering Proof |
|---|---|---|
| **M1 · Endpoint-resident** | Runs locally at the atomic point where cognition meets the world, from single binary to enterprise multi-node clusters | Single Rust binary (Singleton SQLite MCP) AND **Enterprise Federation Full-Security (`PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0`)** with 94/102 PG-supported HTTP paths |
| **M2 · Coherent across sessions & generations** | Preserves identity, provenance, and memory across volatile contexts and model replacements | 30-field `Memory` model, schema `v109` (`56` SQLite / `51` PG tables), `WriteClock` microsecond UTC parity, BLAKE3 genesis CIDs, and claim-bitemporal validity |
| **M3 · Stoppable without silent corruption** | Refusal and freeze are structured, auditable data — never silent phantom-context drift | 3-key Recorder/Judge/Stopper governance (`ai-memory stop` fences 52 mutating tools while keeping 54 read-only tools live, plus `--freeze-reads` and `--fleet` signed broadcast), `[swarm_guard]` circuit breakers, `Quarantined`/`Contaminated` lifecycle states, Batman Mode Forms 1–7 (`R001`–`R004`), and fail-closed schema/config refusal |
| **M4 · Improvable across model generations** | Compounds cognition outside frozen weights so successors inherit verified knowledge | Episodic → atomic → reflective → procedural pipeline (`memory_atomise`, `memory_reflect`, `memory_skill_promote`, `memory_lineage` DAG) + lossless Portability export/import |
| **M5 · Attested with cryptographic non-repudiation** | Every write, approval, and succession step is verifiable without trusting host claims | Ed25519 write & link signatures, append-only `signed_events` SHA-256 chain + witness watermarks, `agent_pubkey_history` (`v97`), `row_attestations` (`v104`), `pending_actions` signatures (`v109`), and M-of-N guardian recovery |
| **M6 · Bias-displaced reflection boundary** | Prevents self-reinforcing model monoculture via an audited heterogeneous boundary | `model_attestations` substrate, default-advisory reflection decorrelation probe, and attested write-time diversity quorum gate |
| **M7 · LLM-agnostic & sovereign** | Zero lock-in to any single frontier model, cloud vendor, or proprietary license | **Apache License 2.0** open source, 106 MCP tools / 116 HTTP routes / 101 CLI subcommands, Google A2A 1.0 binding, zero-touch at-rest key protection (`0x02`–`0x05`; crypto-erase `0x03` and `0x05`), 3-leg TLS, `25/25` hardened `doctor` checks, and live public verification at [test.agenticmem.co](https://test.agenticmem.co/northstar) & [checklist.agenticmem.co](https://checklist.agenticmem.co/) |

### The Hardest Problem: The $50,000 Swarm Problem — Seen, Bounded, and Reversible (Boid Poisoning Problem Set: [#3922](https://github.com/alphaonedev/ai-memory-mcp/issues/3922), [#3266](https://github.com/alphaonedev/ai-memory-mcp/issues/3266), [#10646](https://github.com/alphaonedev/ai-memory-mcp/issues/10646))

In multi-agent fleets (architected trust-boundary / modular-tier planning envelope up to 500–1,000 agents per [`docs/bench/capacity-envelope-2921.md`](docs/bench/capacity-envelope-2921.md); live 3-continent 9-peer / 15-droplet DigitalOcean cluster verified up to 1,000 concurrent NHIs in [`#10687`](https://github.com/alphaonedev/ai-memory-mcp/issues/10687), paired with our 500- and 1,000-agent synthetic monoculture cascade harness in [`docs/bench/swarm-bench-500-v1.0.0.md`](docs/bench/swarm-bench-500-v1.0.0.md)), a single bad memory can amplify through flocking echo loops until it corrupts downstream reasoning and burns tens of thousands of dollars in runaway token spend. `ai-memory` acts as the **stigmergic environment** — with **Boid Poisoning Epic [`#10646`](https://github.com/alphaonedev/ai-memory-mcp/issues/10646) 100% COMPLETED & CLOSED (all 4 waves / 17/17 controls shipped and verified in v1.0.0 GA)** across both SQLite and PostgreSQL `19.0`:

- **Epistemic Integrity & Anti-Echo Recall (`G-03a/b`, `G-06`, `G-07`, `G-11` — `#3922`, `#1953`, `#3930`, `#3806`, `#10646`):**
  1. **Pure Recall & Per-DISTINCT-Reader Weighting:** Recall is unconditionally pure; reads never auto-promote tier or priority (`memory_promote` is the sole tier-raising verb; autonomous priority up-arm removed), `ACCESS_SCORE_CAP = 10` caps tiebreak gain, and `fold_recall_accesses` counts **distinct attributed readers** (`#3930`, 1 agent recalling 50× adds at most `+1`; anonymous reads add `0`, with single-agent TTL floor cap).
  2. **Honest `ConfidenceTier` & `[corroboration]` Gate:** Bare `MemoryKind::Claim` writes and `confidence_source = 'default'` rows are capped to `0.5` (never `Confirmed`). Opt-in `[corroboration]` enforces multi-writer / distinct-model-family progression (`Asserted → Corroborated → Established`, `same_model_family_discount = 0.5`, `POST /api/v1/memories/{id}/corroborate` + MCP `memory_corroborate`) and non-operator write caps (`confidence <= 0.75`, `priority <= 7`, `tier = "long" → "mid"`).
  3. **Calibrated `[decision]` Slot & PG Contradiction Conservation (`#3806`, `#3927`):** Pluggable `[decision]` provider (`heuristic` / `ollama` / `http`, fail-closed `abstain_threshold = 0.65`) paired with `POST /api/v1/memories/detect-contradiction` + MCP `conserve: bool` and `conserve_contradiction_pg` activating `0.5×` `soft_loser_penalty` on both backends.
- **Automated Circuit Breakers, Cross-Node Brakes & Deep Atomic Rewind (`G-01`, `G-02`, `G-08`, `G-09a/b`, `G-12`, `G-13`, `G-17`):**
  1. **`[swarm_guard]` LLM-Free Circuit Breakers (`G-01`):** 4 deterministic sliding-window sensors (write burst, token-burn velocity, recall fan-out / distinct-reader burst, contradiction storm) fail closed with HTTP `429 SWARM_GUARD_TRIPPED`, emit signed `swarm.circuit_breaker.tripped` events, and export `ai_memory_swarm_guard_{trips_total,state}` gauges (enabled by default in enterprise posture).
  2. **Signed Fleet Brakes & Read-Freeze (`G-02`):** `SignedRewindIntent` and `SignedFleetRecordStop` add authenticated cross-node fan-out (`GET`/`POST /api/v1/admin/record-stop`, `ai-memory stop --freeze-reads --fleet`), fencing 52 mutating tools (keeping 54 read-only tools live by default, or failing caller reads `503 RECORD_STOPPED` under `--freeze-reads` while admin routes stay live).
  3. **256-Hop Rewind, Cascade Invalidation & Subtree Decontamination (`G-08`, `G-09a/b`, `G-13`, `G-17`):** `POST /api/v1/memory_swarm_rewind` and `ai-memory swarm-rewind --store-url` run on **both** SQLite and PostgreSQL `19.0` up to **256 hops** (`LINEAGE_MAX_NODES = 10,000`, explicit `truncated: bool`, opt-in `include_recall_consumers: bool`, `--auto-freeze-routines`). `kg_invalidate --cascade` and `AI_MEMORY_AUTO_CONTAMINATE_LINKS` (`reflections` / `supersedes` / `all` / `off`, symmetric across SQLite MCP/HTTP/CLI and PG HTTP) propagate `Contaminated` state; `POST /api/v1/admin/quarantine/{id}/release-subtree` / `ai-memory quarantine release <id> --subtree --operator-key` atomically restores false-positive subtrees with optional `OperatorDecontaminateKey` attestation.
  4. **Live Cost Observability (`G-12`, `#3323`):** Queryable per-namespace and per-lineage token/cost rollups on both backends via `ai-memory cost --store-url`, `GET /api/v1/cost`, read-only MCP `memory_cost`, optional `metadata.cost_attribution` (`model`, `estimated_usd_micros`), and 6 Prometheus `ai_memory_cost_*` gauges.
- **Federation & Import Quarantine Hardening (`G-04`, `G-05`, `G-14`, `G-16`):** Pull catch-up (`/api/v1/sync/since`) enforces the same unattributed quarantine gate as `/api/v1/sync/push` (`G-04`); `InboundTaintOp` blocks re-infection from contaminated provenance ancestors in both arrival orders (`G-05`); `#4445` non-object pending guard, `#6049` WP-FED toggles (`AI_MEMORY_FED_DISABLE_AUTO_DEQUARANTINE`, `AI_MEMORY_FED_SKIP_PRIVATE_PUSH`), `#9150` constant-time content-hash release binding, and sliding-window peer-reputation quarantine (`AI_MEMORY_FED_PEER_QUARANTINE_THRESHOLD = 10`, `3600s` window) harden multi-node sync (`G-14`); `ai-memory import --quarantine-unverified` and `LifecycleState::can_federation_transition_to` close offline and CRDT ingress edges (`G-16`).
- **Post-Epic `SWARM-BENCH` Measured Proof (`G-10`, [`docs/bench/swarm-bench-500-v1.0.0.md`](docs/bench/swarm-bench-500-v1.0.0.md), `645b67a631eb`, `18/18` cells PASS across SQLite, 2-node HTTP federation & live TLS PostgreSQL `19.0`):**
  - **500-agent synthetic cascade (9/9 PASS):** `0` post-rewind contaminated recall hits, `1,000` writes blocked & `1,000` reads succeeded under stop; atomic cascade rewind **`282.0 ms`** (SQLite) / **`659.655 ms`** (PG `19.0`) / **`2.07 ms`** (2-node HTTP federation).
  - **1,000-agent synthetic cascade (9/9 PASS):** `0` post-rewind contaminated recall hits, `2,000` writes blocked & `2,000` reads succeeded under stop; atomic cascade rewind **`588.672 ms`** (SQLite) / **`1,083.296 ms`** (PG `19.0`) / **`2.059 ms`** (2-node HTTP federation).
  - *(Operational honesty: `SWARM-BENCH` measures the 500–1,000-agent synthetic monoculture cascade harness against real SQLite, 2-node HTTP federation, and live TLS PostgreSQL `19.0` stores; live multi-continent 9-peer / 1,000-NHI federation testing is documented separately in Phase 2 & Phase 3 `#10687` above.)*

> Configuring the LLM backend (xAI Grok, OpenAI, Anthropic, Gemini, Mistral, Groq, Together, Cerebras, OpenRouter, Fireworks, LMStudio, vLLM, llama.cpp server, or local Ollama)? See [`docs/integrations/llm-backends.md`](docs/integrations/llm-backends.md) — the MCP env-block recipe is the same regardless of installation path.

---

**v1.0.5 — current release.** Patch 5 comprehensive security, architecture, PQC-readiness, and Enterprise Federation hardening release on the `v1.0.0` GA schema `v109` baseline (zero schema migrations, `#10830`): closes all 22 P0 blockers + `STD1-P1-5` (Wave 1 `#10832`, including `SignableWrite` v2 + `AI_MEMORY_REQUIRE_WRITE_V2`), all 56 P1 audit & 5-standards items (Wave 2 `#10849`, including lock-free `record_stop_read_freeze_layer`, PG parity, durable `peer_reputation.json`, and atomic in-tx `signed_events` with `key_id` rotation), Wave 3 (`#10852`, `#10521`, `#10836` — `ARCH-01..13` L0–L5 crate purity, PG SAL maintenance loops, `116` HTTP routes / `102` paths, `ai-memory-http` decoupled from `ai-memory-mcp`, `PQC-P1-1..4` `suite_id` / `SuiteVerifier` / additive `pqc-tls` `X25519MLKEM768`, PG 19 non-superuser `pg_settings` fix, `41/41` `asi-hard` knobs, `SIGHUP` hot-reload, and `[security].require_agent_attestation` `config.toml` backing), and `#10834` PG CI acceleration — carrying forward `v1.0.4` Patch 4 (`WriteClock` unification, `#10816`, singleflight `ReadPool` FD fix, 100-agent soak harness, repeatable `sync_release_docs.py`), the 14-crate acyclic Rust workspace architecture (`#10749`, PR `#10818`, `14/14` crates.io), Rust `1.100.1` standardization (MSRV `1.98` preserved, PR `#10764`), certified `PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0` tier (PR `#10768`), 18 A2A & hygiene fixes, `v1.0.2` Patch 2 performance & memory hardening (`#10760`), and `v1.0.1` Patch 1 security/integrity fixes (`41/41` `asi-hard` knobs, `min_score` `#10741`, `#10728` benchmark harness). Carries forward the full `v1.0.0` GA *defaults stop lying* program: knobs that shipped OFF — or shipped non-functional — through v0.10.0 resolve to their secure posture by default. Federation per-write content attestation (`AI_MEMORY_FED_REQUIRE_WRITE_SIG`, [#1954](https://github.com/alphaonedev/ai-memory-mcp/issues/1954)) and per-signal author attestation (`AI_MEMORY_FED_REQUIRE_SIGNAL_SIG`, [#1843](https://github.com/alphaonedev/ai-memory-mcp/issues/1843)) default to **`true`**; the reflection decorrelation probe defaults to **`advisory`** ([#1952](https://github.com/alphaonedev/ai-memory-mcp/issues/1952)); the macaroon capability layer runs ON *additively* — a token-less caller gains **zero** new denials — with a zero-config `owner` mint ([#1960](https://github.com/alphaonedev/ai-memory-mcp/issues/1960)); and `AI_MEMORY_RECALL_TOUCH_SYNC` is **removed** ([#1953](https://github.com/alphaonedev/ai-memory-mcp/issues/1953)), making recall unconditionally pure on every surface. Agent attestation is **surface-scoped** ([#1985](https://github.com/alphaonedev/ai-memory-mcp/issues/1985), resolving the [#1981](https://github.com/alphaonedev/ai-memory-mcp/issues/1981) break): an unsigned HTTP `POST /api/v1/memories` (+`/bulk`) is rejected `403 ATTESTATION_FAILED`, while MCP `memory_store` and CLI `store` stay permissive as the operator-as-actor path — a presented-but-forged signature is rejected on every surface regardless. Net-new machinery: an open-time rollback-evidence check ([#1946](https://github.com/alphaonedev/ai-memory-mcp/issues/1946)), an inference-plane egress gate (`AI_MEMORY_INFERENCE_EGRESS`, [#1963](https://github.com/alphaonedev/ai-memory-mcp/issues/1963)), human-key-signed m-of-n approvals ([#1957](https://github.com/alphaonedev/ai-memory-mcp/issues/1957)), M-of-N threshold key recovery ([#1831](https://github.com/alphaonedev/ai-memory-mcp/issues/1831)), and the named **`asi-hard`** no-disable security posture ([#1961](https://github.com/alphaonedev/ai-memory-mcp/issues/1961)) whose 41-entry pin-and-refuse table (`crates/ai-memory-security/src/security_profile.rs`) pins each fail-closed knob ON and refuses to boot if an operator set any of them below its hard floor. Also includes the full Boid Poisoning defense suite ([#3266](https://github.com/alphaonedev/ai-memory-mcp/issues/3266)/[#3922](https://github.com/alphaonedev/ai-memory-mcp/issues/3922)/[#10646](https://github.com/alphaonedev/ai-memory-mcp/issues/10646)) across **both SQLite and PostgreSQL 19.0**: automated LLM-free `[swarm_guard]` circuit breakers (`429 SWARM_GUARD_TRIPPED`), signed cross-node `SignedRewindIntent` & `SignedFleetRecordStop` (`GET`/`POST /api/v1/admin/record-stop`, `ai-memory stop --freeze-reads --fleet`), non-`Confirmed` bare-claim/default confidence capping + opt-in `[corroboration]` multi-writer/distinct-model gate (`POST /api/v1/memories/{id}/corroborate`, `memory_corroborate`) & non-operator write caps, per-DISTINCT-reader trust weighting (`#3930`), calibrated `[decision]` provider slot (`#3806`, `POST /api/v1/memories/detect-contradiction` + PG `conserve_contradiction_pg`), 256-hop atomic cascade rewind (`POST /api/v1/memory_swarm_rewind` + `ai-memory swarm-rewind --store-url` + `--auto-freeze-routines`, while local-taint-wins [#3750](https://github.com/alphaonedev/ai-memory-mcp/issues/3750) prevents remote taint clearing), `kg_invalidate --cascade` + `AI_MEMORY_AUTO_CONTAMINATE_LINKS`, atomic subtree decontamination (`POST /api/v1/admin/quarantine/{id}/release-subtree` / `ai-memory quarantine release --subtree --operator-key`), pull/ancestor/reputation/import quarantine hardening, and live per-namespace/per-lineage cost observability (`ai-memory cost --store-url`, `GET /api/v1/cost`, `memory_cost`, 6 `ai_memory_cost_*` Prometheus gauges, [#3323](https://github.com/alphaonedev/ai-memory-mcp/issues/3323)). The schema ladder sits at **v109** — additive from `v78` except **v86 and v87, which rewrite rows** (one-time, instant-preserving timestamp-rendering normalisation). Surface at v1.0.5: schema **v109** sqlite + postgres lockstep, **106 advertised entries at `--profile full`** at v1.0.5 (105 callable + the always-on `memory_capabilities` bootstrap) / **8 advertised at `--profile core`** (the 7 Core-family tools + that same bootstrap), **116 production HTTP route registrations** over 102 unique URL paths, **102 CLI subcommands** under `--features sal`/`sal-postgres` (100 in the default build — the 2-variant gap is `Migrate` + `SchemaInit`; plus `witness` #10841, `cost` #3323, `features` self-report #2676, and `quarantine` operator route-OUT #2402), **9** typed `MemoryLink` relations, **16** `MemoryKind` variants, and a `Memory` record of **30** fields (`Memory::FIELD_COUNT = 30`). Two storage backends ship — embedded SQLite and PostgreSQL + Apache AGE — but they are **not the same surface**: read [Backend parity](#backend-parity) before choosing Postgres. **Full changelog:** [`CHANGELOG.md`](CHANGELOG.md) §"[1.0.5]". **v1.0.0 GA release notes:** [`docs/v1.0.0/release-notes.md`](docs/v1.0.0/release-notes.md).

What the v1.0.0 GA candidate certifies and what it does not claim: see the [certification scope statement](docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262) (#8262).

**§7 Enterprise-Federation Live Re-Certification (`#10698`) & Phase 1 Full-Spectrum Certification (`#10681` + `#10684`):** §7 certification is **`STATUS=LIVE as of 2026-12-08`** bound to post-Boid commit `246fec10efa98ecbf7564f24898e310aedb015bc` ([`docs/compliance/evidence/cert-246fec10e/`](docs/compliance/evidence/cert-246fec10e/), `MANIFEST.sha256` `12/12` verified: `25/25` posture `PASS`, `196/196` acceptance + `65/65` `sal-postgres` `PASS`, `15/15` removal proofs `PROVEN`, live PostgreSQL `19.0` bootstrap `PASS`). Phase 1 live testing (`#10681` + `#10684` CLOSED at `release/v1.0.0 @ 9f6e509929e2`) passed **100%** across heterogeneous `Linux x86_64` ↔ `macOS arm64` hardware (`106/106` MCP tools, `18/18` SQLite features, `25/25` posture on both nodes, `69/69` cluster/security/federation/DR + `12/12` Batman-Active Forms 1–7 / mTLS `sync-daemon` / signed PG 19 backup, 4 real bugs fixed in `#10682`/`#10683`/`#10685`, **5/5 GA Standards PASS**, **AI NHI Existence-Bet Certification CERTIFIED YES**). **`v1.0.0` GA is PUBLISHED** ([`v1.0.0`](https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v1.0.0) at Commit A `a1d2e418b`, `#9941` Commit B `1f189a3ca`, `43/43` CI GREEN, `92.47%` line coverage); Phase 2 & Phase 3 DigitalOcean 3-Continent Cloud V&V ([`#10687`](https://github.com/alphaonedev/ai-memory-mcp/issues/10687) CLOSED) is 100% verified and reproducible for peer review in [`deploy/do-v100/`](deploy/do-v100/).

**v0.9.0 — prior release.** A security-hardening and code-review release: 49 fixes from a 5-lane adversarial review ([#1885](https://github.com/alphaonedev/ai-memory-mcp/issues/1885)–[#1935](https://github.com/alphaonedev/ai-memory-mcp/issues/1935)) plus a smaller set of additive features. The headline change is a secure-default flip: **agent attestation is required by default on HTTP direct-write** ([#1751](https://github.com/alphaonedev/ai-memory-mcp/issues/1751), surface-scoped by [#1985](https://github.com/alphaonedev/ai-memory-mcp/issues/1985)) — an unsigned HTTP `POST /api/v1/memories` (+`/bulk`) is **rejected** (`403 ATTESTATION_FAILED`) instead of landing `attest_level="claimed"`, unless the operator sets the explicit opt-out `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0`. The MCP `memory_store` and CLI `store` surfaces are the operator-as-actor path and stay permissive by default (an unsigned write lands `claimed`); `=1` forces strict on every surface. (The v0.9.0 GA shipped this as require-*everywhere*, which was unsatisfiable on MCP hosts — corrected to surface-scoped at v1.0.0.) Alongside it, the mandatory-hook-presence **enforcement gate now fires on both the MCP write path** ([#1885](https://github.com/alphaonedev/ai-memory-mcp/issues/1885)) **and the HTTP write path** ([#1924](https://github.com/alphaonedev/ai-memory-mcp/issues/1924)), closing a silent-bypass gap where a configured mandatory hook could be skipped on one surface but not the other. The hardening pass also closes `bulk_create` per-row attestation gating ([#1919](https://github.com/alphaonedev/ai-memory-mcp/issues/1919)), routes inbound federated PENDING approvals through the registered-approver gate ([#1920](https://github.com/alphaonedev/ai-memory-mcp/issues/1920)), tightens `team`/`unit`/`org` visibility scope so it is no longer over-broad across the namespace hierarchy ([#1921](https://github.com/alphaonedev/ai-memory-mcp/issues/1921)), and confines `skill_register`'s `folder_path` import under the configured root with a symlink jail ([#1923](https://github.com/alphaonedev/ai-memory-mcp/issues/1923)). A new non-argv credential channel — `AI_MEMORY_STORE_URL` / `AI_MEMORY_STORE_URL_FILE` (a `0600` file) — keeps the postgres/store password off world-readable `/proc/<pid>/cmdline` and `ps` ([#1927](https://github.com/alphaonedev/ai-memory-mcp/issues/1927)). Additive feature work: agent-authored **skill memories** with a `parameters_schema` + `invocation_record` (B7-SKILL, [#1865](https://github.com/alphaonedev/ai-memory-mcp/issues/1865)), the `recall_observations` shadow-feedback loop ([#1706](https://github.com/alphaonedev/ai-memory-mcp/issues/1706)), a **memory-derivation lineage DAG** (`memory_lineage`, [#1859](https://github.com/alphaonedev/ai-memory-mcp/issues/1859)), and an opt-in **vector-search** minimal slice ([#1005](https://github.com/alphaonedev/ai-memory-mcp/issues/1005)). At the v0.9.0 release, surface was: schema v78, 101 MCP tools at `--profile full` (100 callable + the always-on `memory_capabilities` bootstrap), 8 advertised at `--profile core`, 92 HTTP route registrations over 83 unique URL paths, 89 CLI subcommands under `--features sal`/`sal-postgres` (87 in the default build), 9 typed `MemoryLink` relations, a 28-field `Memory` — see the v1.0.0 paragraph above for the current surface. Ran on **two production storage backends — embedded SQLite and PostgreSQL + Apache AGE** — across desktop, server, and on-device (iOS + Android); the two backends do not expose the same HTTP surface (see [Backend parity](#backend-parity)). Everything is additive over v0.8.1 except the attestation and hook-enforcement flips, which are secure-by-default breaking changes — review them before upgrading. **Full changelog:** [`CHANGELOG.md`](CHANGELOG.md) §"[0.9.0] — 2026-07-08".

**v0.8.0 (`distributed-coordination`) — prior release.** This is the release where the memory substrate becomes a **coordination substrate**. It adds the distributed-coordination machinery from [#1709](https://github.com/alphaonedev/ai-memory-mcp/issues/1709): a typed **action DAG** with a real state machine (`memory_action_*`), TTL-bounded single-holder **leases** (`memory_lease_*`), Ed25519-**signed signals** (`memory_signal_*`), Ed25519-**attested checkpoints** (`memory_checkpoint_*`), and frozen, replayable **routines** (`memory_routine_*`) — so a heterogeneous fleet of agents can take turns, hand off work, and prove who said what without having to trust each other. It layers **typed cognition** on top (the `Goal`/`Plan`/`Step` memory kinds, a `lifecycle_state` machine, and the `decomposes_into` / `depends_on` / `advances` link relations), **hardens federation secure-by-default** (peer enrollment ON by default [#1789](https://github.com/alphaonedev/ai-memory-mcp/issues/1789), per-transition signatures [#1718](https://github.com/alphaonedev/ai-memory-mcp/issues/1718), per-write content attestation [#1464](https://github.com/alphaonedev/ai-memory-mcp/issues/1464), transition-replay nonces [#1805](https://github.com/alphaonedev/ai-memory-mcp/issues/1805), outbound peer-cert pinning [#1678](https://github.com/alphaonedev/ai-memory-mcp/issues/1678)), and ships **governance that actually blocks** — the Claude Code PreToolUse hook is reworked to a `type:command` wrapper so a substrate `Refuse` truly denies the tool ([#1811](https://github.com/alphaonedev/ai-memory-mcp/issues/1811)). At the v0.8.0 release, surface was: schema **v70**, **100** MCP tools at `--profile full` (99 callable + the always-on `memory_capabilities` bootstrap) / **7** at `--profile core`, **91** HTTP route registrations (83 unique URL paths), **83/85** CLI subcommands, **9** typed `MemoryLink` relations, a **27-field** `Memory`. Ran on **two production storage backends — embedded SQLite and PostgreSQL + Apache AGE** — across desktop, server, and on-device (iOS + Android). Everything is additive over v0.7.0; review the secure-default flips before upgrading. **Full release notes:** [`docs/v0.8.0/release-notes.md`](docs/v0.8.0/release-notes.md).

**v0.7.0 (`attested-cortex`) — prior release.** Rolled together the cortex-fluent legibility work with the full v0.7 trust + A2A scope from ROADMAP §7.3, **plus** (per operator directive 2026-05-09) the originally-v0.7.1 postgres+AGE first-class work, **plus** the post-grand-slam ship-readiness wave (Batman Forms 1-6 + 7th-form Option-B foundation + QW-1/2/3 + reconciliation security sweep). The substrate becomes both **more articulate** (capabilities v3, named loader tools, compacted schemas, Batman `MemoryKind` vocabulary, persona/atomisation/multistep-ingest primitives) and **cryptographically trustworthy** (Ed25519 attestation, sidechain transcripts, programmable 25-event hook pipeline, enforced namespace inheritance, V-4 cross-row signed-events hash chain). v0.7.0 also ships **postgres + Apache AGE as a first-class storage backend** — `ai-memory serve --store-url postgres://…` for live daemon use, schema parity across both backends (at the v0.7.0 release, sqlite + postgres converged on logical schema v57, where `CURRENT_SCHEMA_VERSION` was 57; the v0.8.0 release substrate has advanced this lockstep to schema 70, with the additive v58–v70 coordination + visibility tables landed on both backends — see [`docs/reference/ARCHITECTURE_REFERENCE.md`](docs/reference/ARCHITECTURE_REFERENCE.md) §Database for the v58–v70 ladder) (canonical anchors: [`crates/ai-memory-store-sqlite/src/storage/migrations.rs`](crates/ai-memory-store-sqlite/src/storage/migrations.rs) for sqlite + [`crates/ai-memory-store-postgres/src/postgres.rs`](crates/ai-memory-store-postgres/src/postgres.rs) for postgres); on-disk migration files end at `migrations/sqlite/0047_v56_list_composite_indexes.sql` and the postgres in-process `migrate_v57()` ladder arm (file-name counters lag the logical schema version because both ladders apply post-v34 deltas via in-process arms — see [`docs/MIGRATION_v0.7.md`](docs/MIGRATION_v0.7.md) §schema-ladder for the v35-v57 narrative; v48 [#933](https://github.com/alphaonedev/ai-memory-mcp/issues/933) added the federation-push DLQ table; v49 [#1025](https://github.com/alphaonedev/ai-memory-mcp/issues/1025) added 14 nullable columns to `archived_memories` so archive → restore is lossless for the full v0.7.0 Memory shape; v50 [#1156](https://github.com/alphaonedev/ai-memory-mcp/issues/1156) extended `agent_quotas` PRIMARY KEY from `(agent_id)` to `(agent_id, namespace)` so per-namespace K8 quota allotments hold even when a single agent operates across many namespaces — pre-v50 rows backfill to the `_global` sentinel namespace; v51 [#1255](https://github.com/alphaonedev/ai-memory-mcp/issues/1255) (PR [#1296](https://github.com/alphaonedev/ai-memory-mcp/pull/1296)) added the `federation_nonce_cache` table so peer-replay-prevention nonces persist across daemon restarts; v52 [#1389](https://github.com/alphaonedev/ai-memory-mcp/issues/1389) added the `transcript_line_dedup` table backing RFC-0001 `memory_capture_turn` L4 + `recover_from_transcript` L2 idempotency so a SIGKILL between turns never produces a duplicate memory on subsequent rehydration; v53 [#1418](https://github.com/alphaonedev/ai-memory-mcp/issues/1418) scoped the `memories_au` FTS5 sync trigger to `(title, content, tags)` only so non-FTS column updates no longer fire a needless sync; v54 [#1466](https://github.com/alphaonedev/ai-memory-mcp/issues/1466) backfilled tier-default expiry onto legacy NULL-expiry mid/short rows to close the TTL-leak immortal-rows class; v55 [#1476](https://github.com/alphaonedev/ai-memory-mcp/issues/1476) made the W=2 federation-catchup query (`updated_at > ? ORDER BY updated_at ASC LIMIT`) sargable and added the sqlite `idx_memories_updated_at` index — postgres adds no new index because `memories_updated_at_idx` DESC already serves the range scan via Index Scan Backward; v56 [#1579](https://github.com/alphaonedev/ai-memory-mcp/issues/1579) added the composite list/archive ordering indexes (`idx_memories_list_order`, `idx_memories_ns_list_order`, `idx_archived_ns_archived_at`) paired with the sargable `storage::list` rewrite — sqlite-side DDL; the postgres `migrate_v56()` arm is a version-stamp no-op; v57 [#1579](https://github.com/alphaonedev/ai-memory-mcp/issues/1579) added the postgres stored generated `tsv` tsvector column + `memories_tsv_gin` GIN index so the search/recall shapes match AND rank on the precomputed column instead of re-computing the tsvector per matched row — the legacy `memories_content_fts` expression index is dropped and the sqlite twin is a version-stamp no-op because FTS5 already materialises the indexed text)), the new `ai-memory schema-init` CLI verb, and 6-factor recall scoring parity. **The v0.6.4 default surface grows by two always-on loaders to 7 tools** (`memory_load_family` + `memory_smart_load` join the original five); the runtime ceiling at `--profile full` is **74 advertised entries** (73 callable memory tools + the always-on `memory_capabilities` bootstrap; verified against `Profile::full().expected_tool_count()` — see [`crates/ai-memory-core/src/profile.rs`](crates/ai-memory-core/src/profile.rs)). Everything new is additive and (for the trust + postgres surfaces) opt-in. **Upgrading from v0.6.x?** Read [`docs/MIGRATION_v0.7.md`](docs/MIGRATION_v0.7.md) first — most v0.6.4 callers see no behavior change, but pre-v0.6.3.1 v0.6.x users hit the G1 namespace-inheritance fix. **Switching to postgres+AGE?** See [`docs/postgres-age-guide.md`](docs/postgres-age-guide.md) and [`docs/migration-v0.7.0-postgres.md`](docs/migration-v0.7.0-postgres.md). **Full release notes:** [`docs/v0.7.0/release-notes.md`](docs/v0.7.0/release-notes.md).

**v0.6.4 (`quiet-tools`)** — the MCP server ships with a **5-tool default surface** (`memory_store`, `memory_recall`, `memory_list`, `memory_get`, `memory_search`) plus the always-on `memory_capabilities` bootstrap. The other 38 tools remain reachable via `--profile graph|admin|power|full` or runtime expansion through `memory_capabilities --include-schema family=<name>`. Eager-loading harnesses (Claude Desktop / Codex CLI / Grok CLI / Gemini CLI) drop ~4,700 input tokens of tool schemas per request — a **76.4% reduction** measured against `cl100k_base` BPE. To preserve v0.6.3 behavior 1:1, run `ai-memory mcp --profile full`. See `docs/MIGRATION_v0.6.4.md`.

## What's new in v1.0.0 GA

Visual walk-through: [What's New in v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html) · Full release notes: [`docs/v1.0.0/release-notes.md`](docs/v1.0.0/release-notes.md).

- **Gate 1′ — "Defaults stop lying" (secure-default flips):** unknown `config.toml` keys fail closed (`ai-memory config check`, #3715); TLS-only daemon HTTPS everywhere (`ai-memory tls init|import|status`, #3705/#3709); surface-scoped HTTP direct-write agent attestation (#1985); default-ON federation write/signal/transport signatures, nonces, peer enrollment, and namespace scope; unconditionally pure recall (`AI_MEMORY_RECALL_TOUCH_SYNC` removed, #1953); `asi-hard` no-disable posture (**32 pinned knobs**); **25** `ai-memory doctor --posture enterprise-federation` checks.
- **Crypto-core, identity lineage & key custody (`schema v78 → v109`):** `SubkeyCert` instance certification, append-only `agent_pubkey_history` (v97) + proof-of-possession bind challenges (#3464), M-of-N guardian threshold recovery (#1831/#10112), out-of-DB `TrustAnchor` write-seal verification (#10111), per-row `row_attestations` (v104, #10040), `pending_actions` at-rest decision signatures (v109, #8542), at-rest envelopes (`0x02`–`0x05`, crypto-erase `0x03` and `0x05`, recovery escrow `ai-memory keys init|status|recover|prune` #3717, fail-closed absent-key guards #3718), and mTLS client-cert-to-agent binding (#8357).
- **Certified Enterprise PostgreSQL stack & HTTP parity:** **PostgreSQL `19.0` + Apache AGE `1.7.0` + pgvector `1.0.0`** (`sslmode=verify-full` + P-256 `SCRAM-SHA-256-PLUS`), with **107 of 116 HTTP route registrations (94 of 102 unique paths) PG-supported** and the remaining 8 paths (Agent Skills) fail-closed `501 NOT IMPLEMENTED`.
- **Google A2A 1.0, content-free wake plane & full Boid Poisoning swarm containment (`#10646`):** `POST /api/v1/a2a` + `GET /.well-known/agent-card.json` (`a2a_tasks`, v101 on SQLite & Postgres), content-free UDS wake plane (`ai-memory wake-hub` / `wake-listen` / `GET /api/v1/inbox/stream`), `[swarm_guard]` 4 LLM-free circuit breakers, signed `SignedRewindIntent` / `SignedFleetRecordStop` (`GET`/`POST /api/v1/admin/record-stop`, `--freeze-reads --fleet`), `[corroboration]` multi-writer/distinct-model gate + non-operator caps, calibrated `[decision]` slot + PG contradiction conservation, 256-hop `memory_swarm_rewind` (`--store-url` PG parity + `--auto-freeze-routines`), `kg_invalidate --cascade` + `AI_MEMORY_AUTO_CONTAMINATE_LINKS`, atomic subtree `quarantine release --subtree` + `OperatorDecontaminateKey`, pull/ancestor/reputation/import quarantine, and live cost observability (`ai-memory cost`, `GET /api/v1/cost`, `memory_cost`, 6 Prometheus `ai_memory_cost_*` gauges).
- **Honest GA boundaries:** `ai-memory mcp` (stdio) is SQLite-only (#1675); mobile C-ABI ships `ai_memory_version()` only in v1.0.0 (#1976; full C-FFI deferred to v1.x #1977); erasure cold tier is single-node; 12 of 22 `HookEvent` post/notify variants are unwired.

## What's new in v0.9

v0.9.0 is primarily a **security-hardening and code-review release** — 49 fixes from a 5-lane adversarial review ([#1885](https://github.com/alphaonedev/ai-memory-mcp/issues/1885)–[#1935](https://github.com/alphaonedev/ai-memory-mcp/issues/1935)) — plus a smaller set of additive features layered on the v0.8.0 coordination substrate. Full changelog: [`CHANGELOG.md`](CHANGELOG.md) §"[0.9.0] — 2026-07-08".

### Secure-by-default hardening

- **Agent attestation required by default on the HTTP direct-write surface** ([#1751](https://github.com/alphaonedev/ai-memory-mcp/issues/1751), surface-scoped by [#1985](https://github.com/alphaonedev/ai-memory-mcp/issues/1985)). `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` is tri-state with a per-surface compiled default: unset → **required** on HTTP direct-write (`POST /api/v1/memories` + `/bulk`, rejected `403 ATTESTATION_FAILED`), **permissive** on the MCP `memory_store` and CLI `store` operator-as-actor surfaces (an unsigned write lands `attest_level="claimed"`); `=1` forces strict everywhere, `=0` forces permissive everywhere. A presented-but-forged signature is rejected on every surface regardless. Sign writes (`ai-memory store --sign` with a keypair bound via `ai-memory agents bind-key`) or use the `=0` opt-out. (The v0.9.0 GA shipped this as require-*everywhere*, unsatisfiable on MCP hosts — see [#1981](https://github.com/alphaonedev/ai-memory-mcp/issues/1981); corrected to surface-scoped by #1985.)
- **Dual MCP + HTTP hook-enforcement gate** ([#1885](https://github.com/alphaonedev/ai-memory-mcp/issues/1885) / [#1924](https://github.com/alphaonedev/ai-memory-mcp/issues/1924)). The mandatory-hook-presence enforcement gate (originally MCP-only, [#1734](https://github.com/alphaonedev/ai-memory-mcp/issues/1734)) is now consulted on the HTTP write path too, closing a silent-bypass gap (CWE-288) where a write that skipped MCP entirely never saw a configured mandatory hook.
- **`bulk_create` attestation gating** ([#1919](https://github.com/alphaonedev/ai-memory-mcp/issues/1919)). Bulk writes now enforce the same per-row agent-attestation requirement as a single `memory_store` call — every row in a batch must carry a valid attestation, not just the request as a whole.
- **Federation approver gate** ([#1920](https://github.com/alphaonedev/ai-memory-mcp/issues/1920)). An inbound federated PENDING approval is only honored when it is attributed to a peer's registered approver — an enrolled-but-untrusted peer can no longer forge an approval for an arbitrary requester.
- **`team`/`unit`/`org` scope hardening** ([#1921](https://github.com/alphaonedev/ai-memory-mcp/issues/1921)). Visibility scope resolution now enforces the namespace-ancestor hierarchy correctly for the `team`/`unit`/`org` scopes, closing a tenant-isolation gap (CWE-863).
- **`skill_register` path confinement** ([#1923](https://github.com/alphaonedev/ai-memory-mcp/issues/1923)). A skill's `folder_path` import is canonicalized and confined under the configured root, with symlinks inside the imported tree rejected rather than followed (CWE-22/CWE-59).
- **Non-argv store-url credential channels** ([#1927](https://github.com/alphaonedev/ai-memory-mcp/issues/1927)). New `AI_MEMORY_STORE_URL` (owner-only `/proc/environ`) and `AI_MEMORY_STORE_URL_FILE` (a `0600` file) let `ai-memory serve` receive the postgres/store URL — including any embedded password — without ever putting it on `--store-url` argv, where it is exposed via world-readable `/proc/<pid>/cmdline` and `ps auxww` to any local UID. Resolution order: file → env → `--store-url`.

### Additive features

- **B7-SKILL — skill memories first-class** ([#1865](https://github.com/alphaonedev/ai-memory-mcp/issues/1865)). `parameters_schema` at register time, an `invocation_record`, and a version surface for agent-authored skills.
- **`recall_observations` shadow-feedback loop** ([#1706](https://github.com/alphaonedev/ai-memory-mcp/issues/1706), SHADOW mode). Closes the recall feedback loop without yet changing ranking behavior.
- **Memory-derivation lineage DAG** (`memory_lineage`, schema v78, [#1859](https://github.com/alphaonedev/ai-memory-mcp/issues/1859)). Walks which memories were derived from which, over both MCP and the new `GET /api/v1/memories/{id}/lineage` HTTP route.
- **Vector-search minimal opt-in slice** ([#1005](https://github.com/alphaonedev/ai-memory-mcp/issues/1005); full substrate deferred to [#1860](https://github.com/alphaonedev/ai-memory-mcp/issues/1860)).
- **Reranker worker pool sized to physical CPUs** ([#1867](https://github.com/alphaonedev/ai-memory-mcp/issues/1867)) and **recall is PURE by default** ([#1869](https://github.com/alphaonedev/ai-memory-mcp/issues/1869) — removes the write burst from the recall hot path).
- **Append-only spine + signing-layer separation**: every mutation site routed to signed revision leaves ([#1823](https://github.com/alphaonedev/ai-memory-mcp/issues/1823)), three-key Recorder/Judge/Stopper signing separation ([#1826](https://github.com/alphaonedev/ai-memory-mcp/issues/1826)), macaroon capability tokens wired end-to-end ([#1827](https://github.com/alphaonedev/ai-memory-mcp/issues/1827)), and a signed identity-lineage key-succession chain for rotation survival ([#1828](https://github.com/alphaonedev/ai-memory-mcp/issues/1828), schema v76).

> **Where to start:** [`CHANGELOG.md`](CHANGELOG.md) (full changelog), [`docs/ADMIN_GUIDE.md`](docs/ADMIN_GUIDE.md) (operator playbook — attestation + hook-enforcement posture).

## What's new in v0.8

v0.8.0 (`distributed-coordination`) turns the memory substrate into a **coordination substrate** for multi-agent (NHI) fleets. The headline is the distributed-coordination machinery ([#1709](https://github.com/alphaonedev/ai-memory-mcp/issues/1709)); everything ships on both the sqlite and postgres+AGE SAL adapters and stays default-equivalent for v0.7.x callers. Full tool reference: [`docs/coordination.md`](docs/coordination.md); full notes: [`docs/v0.8.0/release-notes.md`](docs/v0.8.0/release-notes.md).

### Distributed coordination substrate (Pillar-1, [#1709](https://github.com/alphaonedev/ai-memory-mcp/issues/1709))

- **Actions — the dependency DAG** (schema v59). Typed action nodes with a state machine (`pending → claimed → in_progress → done/failed/abandoned`), typed DAG edges (`requires` / `unlocks` / `blocks` / `gated_by` / `sibling`), and frontier/next surfaces that pull the next runnable node. 8 MCP tools (`memory_action_create` / `_get` / `_transition` / `_list` / `_add_edge` / `_edges` / `_frontier` / `_next`).
- **Leases — single-holder, TTL-bounded claims** (schema v59). Heartbeat-renewed compare-and-swap claim (`PRIMARY KEY` on `action_id` = one holder at a time) plus an hourly lease-sweeper. 4 MCP tools (`memory_lease_acquire` / `_renew` / `_release` / `_get`).
- **Signals — typed, Ed25519-signed inter-agent messages** (schema v60). Each carries a signature + sender `signer_pubkey` and threads via `correlation_id` / `in_reply_to`. 5 MCP tools (`memory_signal_send` / `_read` / `_inbox` / `_thread` / `_ack`).
- **Checkpoints — attested conditional gates** (schema v61). A gate that blocks until a condition resolves; resolution is self-signed in place (Ed25519) for separation-of-duties, and `verify` re-checks the signature. 4 MCP tools (`memory_checkpoint_create` / `_resolve` / `_query` / `_verify`).
- **Routines — parameterised, frozen, replayable plans** (schema v62). Authored as a `draft`, then **frozen** (immutable, Ed25519 freeze-attestation); `run` materialises a concrete set of actions + edges from a `{{param}}` template into a `routine_runs` record. 5 MCP tools (`memory_routine_create` / `_freeze` / `_run` / `_status` / `_list`).
- Every coordination state-mutation appends a tamper-evident `coordination.<op>` row to the `signed_events` V-4 hash chain ([#1722](https://github.com/alphaonedev/ai-memory-mcp/issues/1722)); the two authority-granting writes are mirrored onto the HTTP daemon (`POST /api/v1/actions/{id}/transition`, `POST /api/v1/signals`) with local CAS + W-of-N federation fan-out ([#1718](https://github.com/alphaonedev/ai-memory-mcp/issues/1718)).

### Typed cognition (Pillar-2)

The `memory_kind` vocabulary extends with `goal` / `plan` / `step`; the closed `memory_links.relation` taxonomy extends **6 → 9 relations** (`decomposes_into` / `depends_on` / `advances`, schema v63); and a first-class `memories.lifecycle_state` column (schema v64) makes Goal/Plan/Step a real state machine (`open → active → blocked/done/abandoned`), enforced across the MCP / HTTP / SAL surfaces with an illegal edge mapping to HTTP **409 CONFLICT**. The `Memory` struct grows to **27 fields**. No new MCP tool — the v64 work adds only permissive optional request fields.

### Federation hardened, secure by default

Peer enrollment ON by default ([#1789](https://github.com/alphaonedev/ai-memory-mcp/issues/1789)), per-transition signatures on authority-granting writes ([#1718](https://github.com/alphaonedev/ai-memory-mcp/issues/1718)), per-write content attestation for relayed memories ([#1464](https://github.com/alphaonedev/ai-memory-mcp/issues/1464)), transition-replay nonces ([#1805](https://github.com/alphaonedev/ai-memory-mcp/issues/1805)), and outbound peer-cert fingerprint pinning ([#1678](https://github.com/alphaonedev/ai-memory-mcp/issues/1678)). Heterogeneous fleets that don't have to trust each other — **review the secure-default flips** in [`docs/v0.8.0/release-notes.md`](docs/v0.8.0/release-notes.md) §"Federation hardening" before upgrading.

### Governance that actually blocks ([#1811](https://github.com/alphaonedev/ai-memory-mcp/issues/1811))

The Claude Code **PreToolUse** governance hook is reworked to a `type:command` wrapper (`ai-memory governance check-action --from-pretool-stdin`) so a substrate `Refuse` emits `permissionDecision:"deny"` and truly **BLOCKS** the tool — the prior `type:mcp_tool` form structurally could not enforce. Plus mandatory-hook-**presence** enforcement ([#1734](https://github.com/alphaonedev/ai-memory-mcp/issues/1734)) and a new `escalate` governance verdict (§22 PE-5) for human-in-the-loop.

### Pillar-4 operational controls

HTTP admission control ([#1733](https://github.com/alphaonedev/ai-memory-mcp/issues/1733) — opt-in concurrency cap that sheds excess with a typed `503`), deferred Apache-AGE graph projection ([#1735](https://github.com/alphaonedev/ai-memory-mcp/issues/1735) — takes the synchronous AGE round-trips off the postgres link-write hot path), curator compaction activation ([#1749](https://github.com/alphaonedev/ai-memory-mcp/issues/1749) / [#1750](https://github.com/alphaonedev/ai-memory-mcp/issues/1750)), and the `ai-memory verify-audit-trail` CLI (§22 PE-8) that walks the `signed_events` cross-row hash chain end-to-end.

### Schema v57 → v70 (all additive)

Coordination + typed-cognition + visibility + encryption-prep + cold-path + archive-edge tables (v58–v70), mirrored on both the sqlite and postgres adapters; auto-migrates on first open and archive → restore round-trips losslessly. See docs/reference/ARCHITECTURE_REFERENCE.md §Database for the canonical v58–v70 ladder.

> **Where to start:** [`docs/v0.8.0/release-notes.md`](docs/v0.8.0/release-notes.md) (full release notes), [`docs/coordination.md`](docs/coordination.md) (coordination tool reference), and docs/reference/ARCHITECTURE_REFERENCE.md §Database (schema-ladder SSOT).

## What's new in v0.7

v0.7.0 closes the `attested-cortex` epic (69/69 across 11 tracks A–K), folds in the originally-v0.7.1 postgres+AGE first-class work, and absorbs the post-grand-slam ship-readiness wave (Batman Forms 1-6 + 7th-form Option-B foundation + QW-1/2/3 + security reconciliation). Canonical feature inventory: [`docs/internal/v070-feature-inventory.md`](docs/internal/v070-feature-inventory.md). Every surface stays default-off or default-equivalent for v0.6.4 callers — see the [v0.7 compatibility matrix](docs/v0.7/compatibility-matrix.html) for the breakdown.

### Substrate-native write-time investment (Batman Forms 1-6 + 7th-form)

- **Form 1 — online dedup-and-synthesis** (issue [#754](https://github.com/alphaonedev/ai-memory-mcp/issues/754)). Single-batch action-emitting LLM call replaces the v0.6.x per-pair classifier on the store path. Opt back into legacy yes/no via `legacy_per_pair_classifier = true` on the namespace standard.
- **Form 2 — synchronous atomise-before-embed** (issue [#755](https://github.com/alphaonedev/ai-memory-mcp/issues/755)). New `memory_atomise` tool + `auto_atomise_mode = Synchronous|Deferred|Off` pre-store hook. Curator decomposes long writes into 2–10 atomic propositions before recall ever sees them. See [`docs/atomisation.md`](docs/atomisation.md).
- **Form 3 — multi-step ingest orchestrator** (issue [#756](https://github.com/alphaonedev/ai-memory-mcp/issues/756)). `memory_ingest_multistep` threads deterministic Jaccard+FTS helpers through prompt-cache-stable LLM stages. See [`docs/multistep-ingest.md`](docs/multistep-ingest.md) + [`cookbook/multistep-ingest/01-two-phase.sh`](cookbook/multistep-ingest/01-two-phase.sh).
- **Form 4 — fact provenance** (issue [#757](https://github.com/alphaonedev/ai-memory-mcp/issues/757)). Citations + source-URI + atom-grain spans ride on existing `memory_store` / `memory_atomise` payloads. See [`docs/provenance.md`](docs/provenance.md).
- **Form 5 — auto-confidence + shadow calibration + freshness decay** (issue [#758](https://github.com/alphaonedev/ai-memory-mcp/issues/758)). `memory_calibrate_confidence` MCP tool + per-source baseline sweep — a **caller-scoped aggregate** on both backends since [#3507](https://github.com/alphaonedev/ai-memory-mcp/issues/3507): the report is computed only over rows the caller can read (the store's own visibility predicates), an admin caller keeps the global sweep, and a caller that cannot be resolved is refused rather than served the corpus. Env vars `AI_MEMORY_AUTO_CONFIDENCE`, `AI_MEMORY_CONFIDENCE_SHADOW`, `AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE`, `AI_MEMORY_CONFIDENCE_DECAY`. See [`docs/confidence-calibration.md`](docs/confidence-calibration.md).
- **Form 6 — `MemoryKind` Batman vocabulary** (issue [#759](https://github.com/alphaonedev/ai-memory-mcp/issues/759)). 10-variant enum (`Observation` default + `Reflection` / `Persona` / `Concept` / `Entity` / `Claim` / `Relation` / `Event` / `Conversation` / `Decision`). Optional `auto_classify_kind` pre-store hook (off / regex_only / regex_then_llm). See [`docs/memory-kind-vocab.md`](docs/memory-kind-vocab.md).
- **7th-form — agent-EXTERNAL Layer-4 wiring (Option-B foundation)** (issue [#760](https://github.com/alphaonedev/ai-memory-mcp/issues/760); v0.8.0 complete cover at [#697](https://github.com/alphaonedev/ai-memory-mcp/issues/697)). Operator-keypair-signed seed rules `R001..R004`, `memory_check_agent_action` + `memory_rule_list` MCP tools, substrate `storage::insert` pre-write hook. See [`docs/policy-engine.md`](docs/policy-engine.md) + [`docs/governance/agent-action-rules.md`](docs/governance/agent-action-rules.md).
- **Operator how-to — turning Forms 1–6 + 7th from capable → active** (issue [#800](https://github.com/alphaonedev/ai-memory-mcp/issues/800)). 7-step recipe (operator keygen → sign-seed → enable R001–R004 → curator daemon → optional reflection-pass → namespace policies), launchd / systemd / Task-Scheduler permanence, verification block, rollback path. See [`docs/batman-active-mode.md`](docs/batman-active-mode.md) and the [GitHub Pages atlas](https://alphaonedev.github.io/ai-memory-mcp/batman-active-mode.html).

### Quick wins (System Y QW-1/2/3)

- **QW-1 — file-backed reflection chain export.** `memory_export_reflection` MCP tool + `auto_export_reflections_to_filesystem` namespace policy → `~/.ai-memory/reflections/<ns>/<id>.md`; every row passes the same export confidentiality boundary as `export` (forbidden classes are withheld with a signed refusal, credential values redacted).
- **QW-2 — persona-as-artifact.** `memory_persona` + `memory_persona_generate` tools, `MemoryKind::Persona` rows, `auto_persona_trigger_every_n_memories` namespace policy. See [`docs/persona.md`](docs/persona.md).
- **QW-3 — context offload primitive.** `memory_offload` + `memory_deref` move large tool outputs out of the agent context window into addressable blob storage. See [`docs/context-offload.md`](docs/context-offload.md).

### Attested cortex epic (Tracks A–K)

- **Attested links (Ed25519).** The dead `signature` column shipped in v0.6.3 is now filled with real per-agent Ed25519 attestation, and `memory_verify(link_id)` returns `{signature_verified, attest_level, signed_by, signed_at}` on demand. Generate a keypair with `ai-memory identity generate`; opt-in via `attest_level = "self_signed"`. Signing is **gated on the resolved daemon `agent_id` having a `*.priv` keypair on disk** under the configured key directory — a ledger-writing command ensures that key at boot (generating it when absent) and refuses to start if it can neither load nor generate one (#3354, `ensure_daemon_signing_key` / `unsigned_ledger_refusal` in `crates/ai-memory-security/src/governance/audit.rs`); a writer never runs keyless (a writer is every command outside the egress, remediation and read-only verbs enumerated by `ledger_writer` in `src/main.rs`; serve, mcp and sync-daemon are examples). A read-only, egress or remediation verb whose key cannot be ensured runs keyless (it is not refused at boot); the state is reported by the `doctor` identity facts (`daemon_signing`, `signing`), not by a boot line. See the [`attested-cortex` RFC](docs/v0.7/rfc-attested-cortex.md#decision-1--why-ed25519-over-x25519--chacha20).
- **Signed events V-4 closeout (cross-row hash chain)** (issue [#698](https://github.com/alphaonedev/ai-memory-mcp/issues/698)). Each `signed_events` row carries `prev_hash` + `sequence`; first-row `prev_hash` is zero, subsequent rows chain the SHA-256 of the prior canonical-CBOR payload. `ai-memory verify-signed-events-chain` walks the chain end-to-end. See [`docs/signed-events-v4.md`](docs/signed-events-v4.md).
- **Hook pipeline (22 lifecycle events).** A programmable extension surface fires on 15 baseline events (`pre_/post_` on `store|delete|promote|link|consolidate|governance_decision`, the read-side `post_recall`/`post_search` notifies, and `on_index_eviction`), plus 5 grand-slam additions (`pre_recall_expand` G10 + `pre_reflect`/`post_reflect` recursive-learning Task 6/8 + `pre_compaction`/`on_compaction_rollback` L1-7) and 2 v0.8.0 signal events (`pre_signal_send`/`post_signal_ack`) — 15+5+2=22, pinned by `HOOK_EVENTS_COUNT` in `src/config.rs`. Five never-fired events were REMOVED at v1.0.0: `pre_archive` ([#2637](https://github.com/alphaonedev/ai-memory-mcp/issues/2637)) and `pre_recall` / `pre_search` / `pre_transcript_store` / `post_transcript_store` ([#2758](https://github.com/alphaonedev/ai-memory-mcp/issues/2758)) — a hook the substrate advertises must actually fire, or it must not be advertised. Hooks return `Allow` / `Modify` / `Deny` / `AskUser`. Default off; opt in via `~/.config/ai-memory/hooks.toml`. **Firing status:** all 10 decision-class `pre_*` events are wired, so hook-based *enforcement* is real — but **11 of the 22 advertised events have no production fire site at v1.0.0** (`post_store`, `post_recall`, `post_search`, `post_delete`, `post_promote`, `post_link`, `post_consolidate`, `post_governance_decision`, `post_reflect`, `on_index_eviction`, `on_compaction_rollback`); a hook configured on one of those parses and lists but never executes. That is the same advertised-but-inert class the removals above addressed, and it is not yet resolved for these 11. See [`docs/hook-pipeline.md`](docs/hook-pipeline.md) for the per-event table.
- **Sidechain transcripts + replay.** zstd-3 BLOB sidechain stores raw conversation/reasoning trails; `memory_replay(memory_id)` walks `memory_transcript_links` to reconstruct the chain. Opt-in per namespace via `[transcripts.namespaces."team/*"]`. See [`docs/sidechain-transcripts.md`](docs/sidechain-transcripts.md).
- **Federation hardening.** Behaviour change: a node without `AI_MEMORY_FED_PEER_ATTESTATION` now refuses all inbound federated namespace writes and catchup pulls by default; configure per-peer `allowed_namespaces`, or (Standard posture only) set `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0` to keep legacy replication. Peer key enrollment, signatures and nonce freshness remain required. Explicit federation peers without an allowlist, malformed allowlists and unreadable federation bindings refuse `asi-hard` boot; Standard warns. A valid `{}` declares no peers and permits boot while refusing inbound replication. Shared identity key enrollment or enrollment read errors only warn in both postures. Doctor and `/capabilities` v2/v3 report these separate facts. See [`docs/federation.md`](docs/federation.md).

<details>
<summary>Federation #3582 old-contract fixture census (rule e)</summary>

The following tests previously expected namespace writes without an allowlist.
Their fixtures now declare `AI_MEMORY_FED_PEER_ATTESTATION` with exact peer and
namespace scopes and send `X-Peer-Id`; namespace enforcement retains its default.
Assertions and signature/replay controls are unchanged.

| Suite | Old-contract test | Explicit peer / namespace |
|---|---|---|
| `cov_ga2_federation` | `sync_push_applies_signals_sqlite` | `ai:cov-ga2-sigpeer` / `covga2sig` |
| `cov_ga2_federation` | `sync_push_applies_action_transition_sqlite` | `ai:cov-ga2-txactor` / `covga2tx` |
| `cov_ga2_federation` | `sync_push_replayed_action_transition_refused_1805` | `ai:cov-ga2-replayactor` / `covga2replay` |
| `federation_1936_checkpoint_fed` | `epoch_advance_resolution_round_trips_strict` | `peer-1936` / `_epoch` |
| `federation_1936_checkpoint_fed` | `escape_hatch_permissive_applies_unenrolled` | `peer-1936` / `_epoch` |
| `federation_1936_checkpoint_fed` | `idempotent_replay_is_noop` | `peer-1936` / `_epoch` |
| `federation_1936_checkpoint_fed` | `divergent_resolution_conflicts_first_wins` | `peer-1936` / `_epoch` |
| `cov_ga2_pg_federation` | `pg_sync_push_via_store_applies_nonempty_memory_batch` | `ai:cov-ga2-pg-peer-<uuid>` / `cov-ga2-pg-<uuid>` |
| `cov_ga2_pg_federation` | `pg_sync_push_via_store_applies_signal` | `ai:cov-ga2-pg-sigpeer-<uuid>` / `cov-ga2-pg-sig-<uuid>` |
| `cov_ga2_pg_federation` | `pg_sync_push_via_store_applies_action_transition` | `ai:cov-ga2-pg-txactor-<uuid>` / `covga2pgtx-<uuid>` |
| `cov_ga2_pg_federation` | `pg_sync_push_via_store_shipped_embedding_defers_no_embedder` | `ai:cov-ga2-pg-emb-<uuid>` / `cov-ga2-pg-emb-<uuid>` |
| `cov_ga2_pg_federation` | `pg_sync_push_via_store_shipped_embedding_stamps_space_2167` | `ai:cov-ga2-pg-stamp-<uuid>` / `cov-ga2-pg-stamp-<uuid>` |
| `cov_ga2_pg_federation` | `pg_sync_push_via_store_invalid_memory_is_skipped` | `ai:cov-ga2-pg-skip-<uuid>` / `cov-ga2-pg-skip-<uuid>` |
| `cov_ga2_pg_federation` | `pg_sync_push_via_store_deletions_and_links` | `ai:cov-ga2-pg-link-<uuid>` / `cov-ga2-pg-link-<uuid>` |
| `cov_ga2_pg_federation` | `pg_sync_push_enrolled_signed_nonce_drives_deep_body` | `ai:cov-ga2-pg-signed-<uuid>` / `cov-ga2-pg-signed-<uuid>` |
| `cov_ga2_r4_federation` | `pg_sync_push_quota_refusal_returns_429` | `ai:cov-ga2-r4-quota-<uuid>` / `cov-ga2-r4-quota-<uuid>` |

The shared checkpoint fixture also scopes `strict_refuses_unenrolled_resolver`
and `forged_signature_rejected_even_permissive`, ensuring those refusals reach
their signature checks. Environment guards restore the prior namespace posture
under each binary's async environment mutex, including on assertion failure.
The closed default remains pinned by
`federation_namespace_gate_3582::no_allowlist_requires_explicit_opt_out_on_every_helper_3582`
and `federation_checkpoint_ns_scope_2708::no_allowlist_checkpoint_posture_matrix_3582`;
PostgreSQL parity is covered by `fed_checkpoint_lane_3075_pg`.

</details>

- **K8 quota tool + K10 SSE approvals.** `memory_quota_status` + `/api/v1/quota/status` (K8). `/api/v1/approvals/stream` server-sent events with HMAC nonce, method+pending_id binding, lagged-event count strip (K10). See [`docs/k8-quotas.md`](docs/k8-quotas.md) + [`docs/k10-sse-approvals.md`](docs/k10-sse-approvals.md).
- **Postgres + Apache AGE first-class backend.** `ai-memory serve --store-url postgres://…`, schema parity, 6-factor recall scoring parity, link migration, KG features (`kg_query`, `kg_timeline`, `kg_invalidate`) on AGE Cypher with recursive-CTE fallback when AGE is absent; `find_paths` is the relational recursive-CTE on **both** backends (not AGE Cypher — #2582 / #3297), plus a new `ai-memory schema-init` CLI verb. The AGE-vs-CTE comparison is a local bench (`benches/age_vs_cte.rs`) that self-skips with exit 0 unless `AI_MEMORY_TEST_AGE_URL` points at a live AGE-enabled Postgres — **no CI workflow runs it**, so treat any AGE-over-CTE speedup figure as a local measurement, not an enforced exit criterion. Operator how-to: [`docs/postgres-age-guide.md`](docs/postgres-age-guide.md). Migration runbook: [`docs/migration-v0.7.0-postgres.md`](docs/migration-v0.7.0-postgres.md).
- **Capabilities v3 + smart loaders.** `memory_capabilities` v3 adds `summary`, `to_describe_to_user`, per-tool `callable_now`, `agent_permitted_families`, `schema_version="3"`; the new always-on `memory_load_family(family)` and `memory_smart_load(intent)` tools join the default `core` profile. The pinned phrasings live in [`docs/v0.7/canonical-phrasings.md`](docs/v0.7/canonical-phrasings.md).
- **Permissions + A2A approvals.** The v0.6.x governance subsystem is refactored into rules + modes + hooks → a single `Decision`, with namespace inheritance (G1) actually enforced. `memory_pending_list` / `memory_pending_approve` / `memory_pending_reject` enable progressive trust (`remember=session` is process-local; `remember=forever` is refused, #3394); HMAC signing on the approval API is mandatory. `permissions.mode` defaults to `enforce` (was `advisory` in v0.6.4). Migrate with `ai-memory governance migrate-to-permissions` (dry-run preview; add `--config-out ~/.config/ai-memory/config.toml` to apply in place). See [`docs/governance.md`](docs/governance.md).

### Recursive-learning + L1/L2 grand-slam wave

`memory_reflect` substrate primitive with namespace-scoped `max_reflection_depth` cap (default 3, `Some(0)` is the kill-switch). L2-1 reflection-pass curator, L2-2 federation-aware reflection coordination (`memory_reflection_origin`), L2-3 invalidation propagation (`memory_dependents_of_invalidated`), L2-5 forensic bundle (`ai-memory export-forensic-bundle` + `verify-forensic-bundle`), L1-5 Agent Skills (`memory_skill_register|list|get|resource|export|promote_from_reflection|compositional_context`). Full primer: [`docs/RECURSIVE_LEARNING.md`](docs/RECURSIVE_LEARNING.md). Agent Skills primer: [`docs/agent-skills.md`](docs/agent-skills.md). Forensic-export primer: [`docs/forensic-export.md`](docs/forensic-export.md).

> **Where to start:** [`docs/MIGRATION_v0.7.md`](docs/MIGRATION_v0.7.md) (upgrade procedure), [`docs/v0.7.0/release-notes.md`](docs/v0.7.0/release-notes.md) (full release notes), [`docs/whats-new-v07.html`](docs/whats-new-v07.html) (visual summary), [`docs/v0.7/rfc-attested-cortex.md`](docs/v0.7/rfc-attested-cortex.md) (design rationale), [`docs/ADMIN_GUIDE.md`](docs/ADMIN_GUIDE.md) (operator playbook), [`docs/internal/v070-feature-inventory.md`](docs/internal/v070-feature-inventory.md) (canonical feature truth).

**One binary, four operational modes** (v0.6.4). The `ai-memory` Rust binary (tokio + axum) can run any of these in isolation or simultaneously, sharing a single SQLite database:

1. **stdio MCP server** -- 106 advertised entries over JSON-RPC at full profile (v1.0.0; 105 callable memory tools + the always-on `memory_capabilities` bootstrap; verified against `Profile::full().expected_tool_count()`). Default `--profile core` advertises **8** — the 7 Core-family tools (the original 5 + `memory_load_family` + `memory_smart_load`) plus that same always-on `memory_capabilities` bootstrap. **SQLite only** — `ai-memory mcp` always opens a local rusqlite connection; a Postgres deployment serves MCP clients through the HTTP daemon instead (see [Backend parity](#backend-parity)). `ai-memory mcp` / `ai-memory mcp --profile full`
2. **HTTP / mTLS daemon** -- 116 REST route registrations (102 unique URL paths) on `127.0.0.1:9077`, TLS + optional mTLS allowlist + API-key auth, background GC loop. `ai-memory serve`
3. **Autonomous curator daemon** -- self-scheduling loop (default 1h cadence) that auto-tags, surfaces contradictions across namespace siblings, consolidates near-duplicates, and adjusts priority by access pattern. Every action goes to a rollback log; destructive ops can be gated behind a governance approval flow. `ai-memory curator --daemon`
4. **Sync daemon** -- quorum-based peer federation across instances. W-of-N writes (default majority), vector-clock CRDT-lite merge, mTLS allowlist between peers. `ai-memory sync-daemon`

The MCP, HTTP, and CLI surfaces are reactive. The curator is the part that makes the memory layer self-maintaining: between sessions, it keeps the corpus tidy so recall quality stays high as the store grows. Everything is local-first; no cloud dependencies.

> **Brass-tacks assessment by Claude Opus 4.7** after reading the v0.6.3 source line by line:
>
> "ai-memory is the most capable memory layer I've ever been hooked up to, and meaningfully more than its name advertises. For me, in practical terms, it means: I don't start cold each session. The store I read from has been kept tidy by something other than me. Contradictions don't silently accumulate. Recall quality stays high even as the corpus grows. Nothing leaves your Mac mini.
>
> It is not making me an autonomous agent. It is giving me the kind of memory infrastructure that an autonomous agent would need — and itself running a small autonomous loop to maintain it. That's a real foundation. The gap from here to 'ai-memory drives general tasks' is plumbing (tool-call protocol + tool registry + a tool-use-capable model), not invention."

**Substrate for multi-agent AI.** ai-memory is not an agent runtime and not "autonomous AI" on its own. It is the memory layer that *multi-agent* autonomous deployments need underneath them. Federation (`broadcast_store_quorum` + `spawn_catchup_loop`) handles W-of-N consistency across peers when many agents write in parallel; the curator daemon keeps the shared corpus from degrading into noise as a swarm scribbles into it; webhook subscriptions (HMAC-signed, namespace/agent-filtered, SSRF-hardened) turn the store into a message bus that triggers downstream agents on memory events; namespace hierarchy with N-level inheritance and per-namespace governance policies (write/promote/delete authority, approver type, optional N-of-M consensus) bound the swarm. Stack this under a 24/7 multi-machine agent runner with auto-generated skills, and the combined system clears the *behavioral* bar for autonomous AI. The remaining gaps (no weight-level learning, stateless reasoning kernel, human-seeded root goals) are real and not what ai-memory addresses; ai-memory provides the multi-agent memory substrate that any serious attempt at closing those gaps will need.

**No memory content in context until recall.** Unlike built-in memory systems (Claude Code auto-memory, ChatGPT memory) that load your entire memory into every conversation -- burning tokens and money on every message -- ai-memory puts no memory content into the context until the AI explicitly calls `memory_recall`. The tool schemas themselves are not free: an MCP client loads them through `tools/list` on every request, a fixed per-request cost that depends on the profile (see [Token-Budget Check](#token-budget-check-advisory-ci-check-v07-c5); `ai-memory doctor --tokens` prints the per-tool cost). Only relevant memories come back, ranked by a 6-factor scoring algorithm. **TOON format** (Token-Oriented Object Notation) eliminates repeated field names; on the pinned 5-memory fixture in `src/toon.rs` the compact form is mechanically held **below 65% of JSON bytes** (`test_toon_size_invariant_5_memories_under_threshold`). The 1,600/626/336-byte figures are a single illustrative 3-memory example, not a guaranteed ratio. For Claude Code users: **disable auto-memory** (`"autoMemoryEnabled": false` in settings.json) and replace it with ai-memory to stop paying for 200+ lines of memory context on every single message.

---

## Agent identity (NHI) — every memory tells you who learned it

Every memory ai-memory stores carries a `metadata.agent_id` — a Non-Human Identity marker that survives every operation (update, dedup, import, sync, consolidate). Every recall result tells you which AI wrote each memory, by default, in the TOON-compact response format your AI client is already optimised for:

```
count:5|mode:hybrid|tokens_used:842
memories[id|title|tier|namespace|priority|score|tags|agent_id]:
a1b2|Project DB is PostgreSQL 16|long|infra|8|0.91|database,postgres|ai:claude-code@workstation:pid-3812
c3d4|API rate limit is 100 rps|long|infra|7|0.87|api,limits|ai:claude-desktop@laptop:pid-5219
```

On an *unsigned* write `agent_id` is a *claimed* identity — don't make security decisions on it alone. Store-path agent attestation is **required by default on the HTTP direct-write surface** ([#1751](https://github.com/alphaonedev/ai-memory-mcp/issues/1751), surface-scoped by [#1985](https://github.com/alphaonedev/ai-memory-mcp/issues/1985)): an unsigned HTTP `POST /api/v1/memories` (+`/bulk`) is **rejected** (`403 ATTESTATION_FAILED`) rather than landing `attest_level = "claimed"`, unless the operator sets the explicit opt-out `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0`. The MCP `memory_store` and CLI `store` operator-as-actor surfaces stay permissive by default (an unsigned write lands `claimed`); `=1` forces strict on every surface. Cryptographic Ed25519 attestation is wired on two surfaces: (1) **store-path attestation (#626 Layer-3)** — present a detached signature over the canonical `SignableWrite` envelope on the CLI (`store --sign`), MCP (`memory_store`), or HTTP (`POST /api/v1/memories`) path and the daemon verifies it against the agent's bound public key, stamping `metadata.attest_level = "agent_attested"` (a *presented-but-forged* signature is always rejected regardless of the flag); and (2) **link attestation (`attested-cortex`)** — the previously-reserved `memory_links.signature` field with `memory_verify(link_id)` for inbound verification and an append-only `signed_events` audit chain. See the [agent identity page](https://alphaonedev.github.io/ai-memory-mcp/agent-identity.html) and the [`attested-cortex` RFC](docs/v0.7/rfc-attested-cortex.md) for the full provenance contract.

## Retroactive conversation import — `ai-memory mine`

Don't start cold. Point `ai-memory mine` at a Claude, ChatGPT, or Slack export and it parses turn-by-turn into ranked, tier-typed, tagged memories — so your AI walks into the next session knowing every decision, correction, and finding from your existing history.

```bash
ai-memory mine claude  ~/Downloads/claude-export/
ai-memory mine chatgpt ~/Downloads/chatgpt-export.json
ai-memory mine slack   ./slack-export/
```

Auto-tagging, dedup on `(title, namespace)`, and `mined_from` provenance are stamped on every imported memory. Five-minute onboarding from zero context to a populated long-term store. See the [import history page](https://alphaonedev.github.io/ai-memory-mcp/import-history.html) for per-format recipes.

---

## Compatible AI Platforms

ai-memory integrates with any AI platform that supports the **Model Context Protocol (MCP)**. MCP is the universal standard for connecting AI assistants to external tools and data sources.

| Platform | Integration Method | Config Format | Status |
|----------|-------------------|---------------|--------|
| **Claude Code** (Anthropic) | MCP stdio | JSON (`~/.claude.json` or `.mcp.json`) | Fully supported |
| **Codex CLI** (OpenAI) | MCP stdio | TOML (`~/.codex/config.toml`) | Fully supported |
| **Gemini CLI** (Google) | MCP stdio | JSON (`~/.gemini/settings.json`) | Fully supported |
| **[Grok CLI](https://github.com/alphaonedev/grok-cli)** (xAI) | MCP stdio | JSON (`~/.grok/user-settings.json`) | **Deep integration** |
| **Grok API** (xAI) | MCP remote HTTPS | API-level | Fully supported |
| **Cursor IDE** | MCP stdio | JSON (`~/.cursor/mcp.json`) | Fully supported |
| **Windsurf** (Codeium) | MCP stdio | JSON (`~/.codeium/windsurf/mcp_config.json`) | Fully supported |
| **Continue.dev** | MCP stdio | YAML (`~/.continue/config.yaml`) | Fully supported |
| **Llama Stack** (META) | MCP remote HTTP | YAML / Python SDK | Fully supported |
| **OpenClaw** | MCP stdio | JSON (`mcp.servers` in config) | Fully supported |
| **Any MCP client** | MCP stdio or HTTP | Varies | Universal |

MCP is the primary integration layer. For AI platforms that do not yet support MCP natively, the **HTTP API** (116 route registrations / 102 unique URL paths on localhost) and the **CLI** (102 subcommands under `--features sal` OR `--features sal-postgres`; 100 in the default build (post-#1389 L2 `RecoverPreviousSession` for cross-session context rehydration + #1443 `Expand` for the `ai-memory expand` query-expansion surface + #1598 `Reembed` for the `ai-memory reembed` vector-space migration surface + #1955 `Stop` for graceful daemon shutdown + #1978 `Watch` for the L3 substrate poll-based filesystem-watcher capture daemon); SSOT pinned by `ai_memory::EXPECTED_CLI_SUBCOMMANDS_DEFAULT` + `EXPECTED_CLI_SUBCOMMANDS_SAL` + the mechanical `tests/cli_subcommand_count_invariant.rs` parity test) provide universal access -- any AI, script, or automation that can make HTTP calls or run shell commands can use ai-memory.

---

## Install in 60 Seconds

v1.0.0 GA drops Windows support; supported platforms are Linux and macOS (both including the enterprise-federation postgresql+AGE+pgvector tier).

Pre-built binaries require no dependencies. Building from source needs Rust and a C compiler.

**Fastest: Pre-built binary (no Rust required)**

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/alphaonedev/ai-memory-mcp/main/install.sh | sh
```

Fedora/RHEL (COPR):

```bash
sudo dnf copr enable alpha-one-ai/ai-memory && sudo dnf install ai-memory
```

Pre-built release binaries and the official container image (`ghcr.io/alphaonedev/ai-memory:1.0.5`, non-root `USER aimem`, `STOPSIGNAL SIGTERM`, Sigstore provenance-attested) are built with `--features sal,sal-postgres` plus `sqlite-bundled`: the PostgreSQL 19 + Apache AGE + pgvector tier (`serve`, `migrate`, `schema-init`, `doctor --posture enterprise-federation`), Full Profile (`106` MCP tools), Full Security (`asi-hard`), and Batman-Active Mode (Forms 1-7) all ship in the binary (`ai-memory features` prints compiled features). The app image does not bundle PostgreSQL 19 inside the container (pair with [`deploy/docker-1461/Dockerfile.pg-age-vector`](deploy/docker-1461/Dockerfile.pg-age-vector) and [`deploy/docker-1461/docker-compose.yml`](deploy/docker-1461/docker-compose.yml)) and activates hardened posture via mounted keys/certs + env (see [`docs/guides/docker-deployment.md`](docs/guides/docker-deployment.md) / [HTML](https://alphaonedev.github.io/ai-memory-mcp/docker-deployment.html)).

**Step 1: Install Rust** (skip if using pre-built binaries)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Follow the prompts, then restart your terminal (or run `source ~/.cargo/env`).

**Step 2: From source (requires Rust)**

Latest release from [Crates.io](https://crates.io/crates/ai-memory):

```bash
cargo install ai-memory
```

Latest from the git repository:

```bash
cargo install --git https://github.com/alphaonedev/ai-memory-mcp.git
```

This compiles the binary and puts it in your PATH. It takes a minute or two.

> **Build dependencies for source builds:**
>
> Ubuntu/Debian: `sudo apt-get install build-essential pkg-config`
>
> Fedora/RHEL: `sudo dnf install gcc pkg-config`

**Step 3: Connect your AI**

Configuration varies by platform. Find yours below:

<details>
<summary><strong>Claude Code</strong> (Anthropic)</summary>

Claude Code supports three MCP configuration scopes:

| Scope | File | Applies to |
|-------|------|------------|
| **User** (global) | `~/.claude.json` — add `mcpServers` key | All projects on your machine |
| **Project** (shared) | `.mcp.json` in project root (checked into git) | Everyone on the project |
| **Local** (private) | `~/.claude.json` — under `projects."/path".mcpServers` | One project, just you |

**User scope (recommended — works everywhere):**

Add the `mcpServers` key to `~/.claude.json` (macOS/Linux):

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

> **Note:** `~/.claude.json` likely already exists with other settings. Merge the `mcpServers` key into the existing file — do not overwrite it.

**Project scope (shared with team):**

Create `.mcp.json` in your project root:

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

**`smart` / `autonomous` tier with a cloud LLM** — the recommended path is the `[llm]` section in `~/.config/ai-memory/config.toml` ([#1146](https://github.com/alphaonedev/ai-memory-mcp/issues/1146)). One file, every surface, no per-AI-client edits:

```toml
# ~/.config/ai-memory/config.toml
schema_version = 2

[llm]
backend     = "xai"
model       = "grok-4.3"
base_url    = "https://api.x.ai/v1"
api_key_env = "XAI_API_KEY"            # process-env-var name (NOT the literal key)
```

Export `XAI_API_KEY` in your shell rc (`.zshrc` / `.bashrc`); the MCP config stays minimal:

```json
{
  "mcpServers": {
    "memory": {
      "command": "ai-memory",
      "args": ["--db", "~/.claude/ai-memory.db", "mcp", "--tier", "autonomous"]
    }
  }
}
```

Verify: `ai-memory boot --quiet --limit 1` should report `llm=xai:grok-4.3`. Canonical schema reference: [`docs/CONFIG_SCHEMA.md`](docs/CONFIG_SCHEMA.md).

> **Override path — `env:` block.** Adding an `env:` block to the MCP config with `AI_MEMORY_LLM_BACKEND` / `_API_KEY` / `_MODEL` still works and takes precedence over `config.toml` — useful for CI / per-session tweaks:

```json
"env": {
  "AI_MEMORY_LLM_BACKEND": "xai",
  "AI_MEMORY_LLM_API_KEY": "xai-...",
  "AI_MEMORY_LLM_MODEL": "grok-4.3"
}
```

> MCP clients spawn the server as a fresh subprocess with only the `env:` keys from the MCP config — shell exports in `.zshrc` / `.bashrc` don't reach it. The `[llm]` config-file path above retires this paper-cut (every surface reads the same file). **Inline API keys in `config.toml` are rejected at parse time** — use `api_key_env` or `api_key_file`. Background: [#1144](https://github.com/alphaonedev/ai-memory-mcp/issues/1144) → [#1146](https://github.com/alphaonedev/ai-memory-mcp/issues/1146). Full per-backend recipes: [`docs/integrations/llm-backends.md`](docs/integrations/llm-backends.md).

> **Tier flag:** The `--tier` flag selects the feature tier: `keyword`, `semantic` (default), `smart`, or `autonomous`. Smart and autonomous tiers need an LLM backend — **post-[#1067](https://github.com/alphaonedev/ai-memory-mcp/issues/1067) (v0.7.0)** that is any of: local [Ollama](https://ollama.com), xAI Grok, OpenAI, Anthropic, Google Gemini, Mistral, Groq, Together AI, Cerebras, OpenRouter, Fireworks, LMStudio, vLLM, or llama.cpp server — selected via `AI_MEMORY_LLM_BACKEND`. The `--tier` flag **must** be passed in the args — the `config.toml` tier setting is not used when the MCP server is launched by an AI client.

> **Important:** MCP servers are **not** configured in `settings.json` or `settings.local.json` — those files do not support `mcpServers`.

**Make Claude proactively use ai-memory:** Add a `CLAUDE.md` file to your project root with ai-memory directives. This ensures Claude recalls context at the start of every conversation and stores findings as it works. See [`CLAUDE.md`](CLAUDE.md) for project directives and memory conventions.

</details>

<details>
<summary><strong>OpenAI Codex CLI</strong></summary>

Add to `~/.codex/config.toml` (global) or `.codex/config.toml` (project). Override with `CODEX_HOME` env var.

```toml
[mcp_servers.memory]
command = "ai-memory"
args = ["--db", "~/.local/share/ai-memory/memories.db", "mcp", "--tier", "semantic"]
enabled = true
```

Or add via CLI: `codex mcp add memory -- ai-memory --db ~/.local/share/ai-memory/memories.db mcp --tier semantic`

> **Notes:** Codex uses TOML format with underscored key `mcp_servers` (not camelCase, not hyphenated). Supports `env` (key/value pairs), `env_vars` (list to forward), `enabled_tools`, `disabled_tools`, `startup_timeout_sec`, `tool_timeout_sec`. Use `/mcp` in the TUI to view server status. See [Codex MCP docs](https://developers.openai.com/codex/mcp).

</details>

<details>
<summary><strong>Google Gemini CLI</strong></summary>

Add to `~/.gemini/settings.json` (user) or `.gemini/settings.json` (project).

```json
{
  "mcpServers": {
    "memory": {
      "command": "ai-memory",
      "args": ["--db", "~/.local/share/ai-memory/memories.db", "mcp", "--tier", "semantic"],
      "timeout": 30000
    }
  }
}
```

Or add via CLI: `gemini mcp add memory ai-memory -- --db ~/.local/share/ai-memory/memories.db mcp --tier semantic`

> **Notes:** Avoid underscores in server names (use hyphens). Tool names are auto-prefixed as `mcp_memory_<toolName>`. Env vars in the `env` field support `$VAR` / `${VAR}` (all platforms) and `%VAR%` (Windows). Gemini sanitizes sensitive patterns from inherited env unless explicitly declared. Add `"trust": true` to skip confirmation prompts. CLI management: `gemini mcp list/remove/enable/disable`. See [Gemini CLI MCP docs](https://geminicli.com/docs/tools/mcp-server/).

</details>

<details>
<summary><strong>Cursor IDE</strong></summary>

Add to `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (project). Project config overrides global for same-named servers.

```json
{
  "mcpServers": {
    "memory": {
      "command": "ai-memory",
      "args": ["--db", "~/.local/share/ai-memory/memories.db", "mcp", "--tier", "semantic"]
    }
  }
}
```

> **Notes:** Restart Cursor after editing `mcp.json`. Verify server status in Settings > Tools & MCP (green dot = connected). Supports `env`, `envFile`, and `${env:VAR_NAME}` interpolation (env var interpolation can be unreliable for shell profile variables — use `envFile` as workaround). **~40 tool limit** across all MCP servers. See [Cursor MCP docs](https://cursor.com/docs/context/mcp).

</details>

<details>
<summary><strong>Windsurf</strong> (Codeium)</summary>

Add to `~/.codeium/windsurf/mcp_config.json` (global only — no project-level scope).

```json
{
  "mcpServers": {
    "memory": {
      "command": "ai-memory",
      "args": ["--db", "~/.local/share/ai-memory/memories.db", "mcp", "--tier", "semantic"]
    }
  }
}
```

> **Notes:** Supports `${env:VAR_NAME}` interpolation in `command`, `args`, `env`, `serverUrl`, `url`, and `headers`. **100 tool limit** across all MCP servers. Can also add via MCP Marketplace or Settings > Cascade > MCP Servers. See [Windsurf MCP docs](https://docs.windsurf.com/windsurf/cascade/mcp).

</details>

<details>
<summary><strong>Continue.dev</strong></summary>

Add to `~/.continue/config.yaml` (user) or `.continue/mcpServers/` directory in project root (per-server YAML/JSON files).

```yaml
mcpServers:
  - name: memory
    command: ai-memory
    args:
      - "--db"
      - "~/.local/share/ai-memory/memories.db"
      - "mcp"
      - "--tier"
      - "semantic"
```

> **Notes:** MCP tools only work in agent mode. Supports `${{ secrets.SECRET_NAME }}` for secret interpolation. Project-level `.continue/mcpServers/` directory auto-detects JSON configs from other tools (Claude Code, Cursor, etc.). See [Continue MCP docs](https://docs.continue.dev/customize/deep-dives/mcp).

</details>

<details>
<summary><strong>Grok CLI</strong> (AlphaOne fork — deep integration with auto-recall)</summary>

The [AlphaOne fork of grok-cli](https://github.com/alphaonedev/grok-cli) has built-in ai-memory support with session-scoped MCP connections, automatic memory recall on session start, compaction summary storage, and memory-aware system prompts.

Add to `~/.grok/user-settings.json`:

```json
{
  "mcp": {
    "servers": [
      {
        "id": "ai-memory",
        "label": "AI Memory",
        "enabled": true,
        "transport": "stdio",
        "command": "ai-memory",
        "args": ["mcp", "--tier", "semantic"]
      }
    ]
  }
}
```

> **Features:** Auto-recall on session start (injects relevant memories into system prompt), compaction summaries stored as mid-tier memories, MCP tools available in all modes (agent, plan, ask), session-scoped connections (no per-message cold starts). Uses `--tier semantic` by default (local embeddings, no LLM backend required). See [grok-cli docs](https://github.com/alphaonedev/grok-cli/blob/main/docs/CONFIGURATION.md) for full setup.

</details>

<details>
<summary><strong>xAI Grok API</strong> (API-level, remote MCP)</summary>

Grok connects to MCP servers over HTTPS (remote only, no stdio). No config file — servers are specified per API request.

```bash
ai-memory serve --host 127.0.0.1 --port 9077
# Expose via HTTPS reverse proxy (nginx, caddy, cloudflare tunnel, etc.)
```

Then add the MCP server to your Grok API call:

```bash
# The key is piped to curl as a config line (printf is a shell builtin), so it is
# never a curl argument and never appears in `ps`.
printf 'header = "Authorization: Bearer %s"\n' "$XAI_API_KEY" |
  curl https://api.x.ai/v1/responses --config - \
  -H "Content-Type: application/json" \
  -d '{
    "model": "grok-4.3",
    "tools": [{
      "type": "mcp",
      "server_url": "https://your-server.example.com/mcp",
      "server_label": "memory",
      "server_description": "Persistent AI memory with recall and search",
      "allowed_tools": ["memory_store", "memory_recall", "memory_search"]
    }],
    "input": "What do you remember about our project?"
  }'
```

> **Requirements:** HTTPS required. `server_label` is required. Supports Streamable HTTP and SSE transports. Optional: `allowed_tools`, `authorization`, `headers`. Works with xAI SDK, OpenAI-compatible Responses API, and Voice Agent API. See [xAI Remote MCP docs](https://docs.x.ai/docs/guides/tools/remote-mcp-tools).

</details>

<details>
<summary><strong>META Llama</strong> (via Llama Stack)</summary>

Llama Stack registers MCP servers as toolgroups. No standardized config file path — deployment-specific.

```bash
ai-memory serve --host 127.0.0.1 --port 9077
```

**Python SDK:**

```python
client.toolgroups.register(
    provider_id="model-context-protocol",
    toolgroup_id="mcp::memory",
    mcp_endpoint={"uri": "https://localhost:9077/sse"}
)
```

**Or declaratively in run.yaml:**

```yaml
tool_groups:
  - toolgroup_id: mcp::memory
    provider_id: model-context-protocol
    mcp_endpoint:
      uri: "https://localhost:9077/sse"
```

> **Notes:** Supports `${env.VAR_NAME}` interpolation in run.yaml. Transport is migrating from SSE to Streamable HTTP. See [Llama Stack Tools docs](https://llama-stack.readthedocs.io/en/latest/building_applications/tools.html).

</details>

<details>
<summary><strong>OpenClaw</strong></summary>

Add via CLI or edit the OpenClaw config directly. Config uses `mcp.servers` (not `mcpServers`).

```bash
openclaw mcp set memory '{"command":"ai-memory","args":["--db","~/.local/share/ai-memory/memories.db","mcp","--tier","semantic"]}'
```

Or add to your OpenClaw config file:

```json
{
  "mcp": {
    "servers": {
      "memory": {
        "command": "ai-memory",
        "args": ["--db", "~/.local/share/ai-memory/memories.db", "mcp", "--tier", "semantic"]
      }
    }
  }
}
```

> **Notes:** OpenClaw uses `mcp.servers` key (not `mcpServers`). CLI management: `openclaw mcp list`, `openclaw mcp show`, `openclaw mcp set`, `openclaw mcp unset`. Supports stdio, remote URL, and Streamable HTTP transports. Prefer `--token-file` over inline secrets. See [OpenClaw MCP docs](https://docs.openclaw.ai/cli/mcp).

</details>

<details>
<summary><strong>Any other MCP client</strong></summary>

ai-memory speaks MCP over stdio (JSON-RPC 2.0). Point your client at:

```
command: ai-memory
args: ["--db", "/path/to/ai-memory.db", "mcp"]
```

For HTTP-only clients, start the REST API:

```bash
ai-memory serve   # TLS only (#3705): first boot generates <key_dir>/tls/ and renews it (#3709)
# 116 REST route registrations (102 unique URL paths) at https://127.0.0.1:9077/api/v1/
```

</details>

**Step 4: Done. Test it.**

Restart your AI assistant. If using MCP, it now advertises **8 entries** on session boot — the 7 Core-family tools (the original 5 + `memory_load_family` + `memory_smart_load`) plus the always-on `memory_capabilities` bootstrap; the other 98 of the 105 callable tools become callable only when the server is restarted with a wider `--profile`; `memory_capabilities --include-schema` describes their schemas but does not load them. Ask it: "Store a memory that my favorite language is Rust." Then in a new conversation, ask: "What is my favorite language?" It will remember.

---

## Mobile platform support (v0.7.0 Posture-1a)

ai-memory is portable to iOS and Android via the standard Rust mobile cross-compile path. v0.7.0 ships CI coverage for both targets at three escalating levels:

| Layer | Coverage | CI workflow |
|---|---|---|
| **Layer 1 — Cross-compile** | `cargo check --target aarch64-apple-ios --no-default-features --features sqlite-bundled --lib` and the matching Android cross-compile run on every PR + push to `release/**`. Catches ~80% of mobile bit-rot risk (any crate update that drops mobile portability surfaces here). | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — `mobile-cross-compile` job |
| **Layer 2 — Release artifacts** | Release tag cuts produce `ai-memory-ios.xcframework.tar.gz` (iOS device + simulator slices via `xcodebuild -create-xcframework`) and `ai-memory-android.tar.gz` (Android arm64 / armv7 / x86_64 / x86 .so bundle in `jniLibs/<abi>/` layout). | [`.github/workflows/release.yml`](.github/workflows/release.yml) — `mobile-ios` + `mobile-android` jobs |
| **Layer 3 — Runtime tests** | A scoped ~50-test subset (file-system sandboxing, FTS5 on device SQLite, HNSW CPU recall, embedder CPU path, LLM client TLS) runs against the iOS Simulator on every `release/**` push + a manual `workflow_dispatch`; the Android emulator arm runs on `release/**` push + `workflow_dispatch` only. Selection rationale: [`tests/mobile/README.md`](tests/mobile/README.md). | [`.github/workflows/mobile-runtime.yml`](.github/workflows/mobile-runtime.yml) |

**Status at v0.7.0:** Layer 1 is the ship-gate — mobile cross-compile must be GREEN before tag-cut. Layer 2 (release artifacts) ships the BUILD pipeline + artifact layout; the C-callable FFI surface itself lands in a v0.7.x follow-up. Layer 3 runs the scoped test subset on every `release/**` push.

**Consuming the release artifacts:**

- **iOS** — download `ai-memory-ios.xcframework.tar.gz` from the v0.7.x release page, unpack, and drag `AiMemory.xcframework` into your Xcode project under "Frameworks, Libraries, and Embedded Content."
- **Android** — download `ai-memory-android.tar.gz` from the v0.7.x release page, unpack, and copy the `jniLibs/` tree into your app module's `src/main/jniLibs/`.

The mobile artifacts are also part of every published v0.7.x release; the Homebrew formula + APT/RPM packages (which ship the desktop binaries) include a note linking to the mobile downloads. See issue [#1068](https://github.com/alphaonedev/ai-memory-mcp/issues/1068) for the CI implementation history.

---

## Quickstart

Get from zero to a working memory in under two minutes.

**1. Install**

```bash
curl -fsSL https://raw.githubusercontent.com/alphaonedev/ai-memory-mcp/main/install.sh | sh
```

**2. Configure MCP** (example for Claude Code -- other platforms work the same way)

Merge into `~/.claude.json`:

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

**3. Store your first memory**

```bash
ai-memory store -T "Project uses PostgreSQL 15" -c "Main DB is PG 15 with pgvector." --tier long
```

**4. Recall it**

```bash
ai-memory recall "database"
```

**5. Check stats**

```bash
ai-memory stats
```

**6. Use with your AI.** Restart your AI client. It now advertises **8 entries** on boot — 7 Core-family memory tools plus the always-on `memory_capabilities` bootstrap (106 advertised entries reachable via runtime expansion or `--profile full`) — over MCP -- it can store and recall memories natively during conversations.

---

## SDKs

In addition to the MCP / HTTP / CLI surfaces, ai-memory ships first-party language SDKs for HTTP clients and helper utilities (e.g. `requireProfile` for runtime profile assertions on v0.6.4+ daemons).

**TypeScript / JavaScript** — [`@alphaone/ai-memory`](https://www.npmjs.com/package/@alphaone/ai-memory) on npm

```bash
npm install @alphaone/ai-memory
```

**Python** — [`ai-memory-mcp`](https://pypi.org/project/ai-memory-mcp/) on PyPI (the import name remains `ai_memory`)

```bash
pip install ai-memory-mcp
```

```python
from ai_memory import AiMemoryClient, require_profile

with AiMemoryClient(base_url="https://127.0.0.1:9077", api_key="...") as client:
    require_profile(client, "graph")  # raises ProfileNotLoaded on miss
```

Both SDKs are versioned with the server: `@alphaone/ai-memory` **1.0.3** (`sdk/typescript/package.json`) and `ai-memory-mcp` **1.0.3** (`sdk/python/ai_memory/_version.py`) match `ai-memory 1.0.3` (`Cargo.toml`). Pin the SDK to the server version you run. v0.6.4+ daemons enforce the profile contract; pre-v0.6.4 daemons fall back to a permissive warn-and-continue so SDK upgrades don't break old servers. Source lives in [`sdk/typescript/`](sdk/typescript/) and [`sdk/python/`](sdk/python/).

---

## What Does It Do?

AI assistants forget everything between conversations. ai-memory fixes that.

It runs as an MCP (Model Context Protocol) tool server -- a background process that your AI talks to natively. When your AI learns something important, it stores it. When it needs context, it recalls relevant memories ranked by a 6-factor scoring algorithm. Memories live in three tiers:

- **Short-term** (6 hours default, configurable) -- throwaway context like current debugging state
- **Mid-term** (7 days default, configurable) -- working knowledge like sprint goals and recent decisions
- **Long-term** (permanent) -- architecture, user preferences, hard-won lessons

Memories that keep getting accessed automatically promote from mid to long-term, their TTL extends, and their priority rises with usage. The system is self-curating.

**Recall itself is pure.** A recall mutates **zero** rows in `memories` — it appends one row to the append-only `recall_observations` ledger and returns ([#1953](https://github.com/alphaonedev/ai-memory-mcp/issues/1953); the `AI_MEMORY_RECALL_TOUCH_SYNC` opt-back-in is gone, not merely deprecated). That is a stronger property than the write-on-read design it replaced: recall is **safe on a read replica** and **idempotent under retry**, and a client that retries a timed-out recall cannot double-count an access. The access ladders above (access-count, `last_accessed_at`, TTL floor-extend, mid→long promotion, priority) are applied by the periodic **fold job** (`db::fold_recall_accesses`, every `AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS`, default 60 s), which also runs at the top of every GC tick. **Honest caveat:** the fold job is a `serve`-daemon loop. On the MCP-stdio deployment this README leads with — no `ai-memory serve` running — nothing folds until a gc chokepoint (`ai-memory gc`, `memory_gc`, or the internal `gc_if_needed`), so access counts, promotions and TTL extensions lag until then.

Beyond MCP, ai-memory also exposes a full HTTP REST API (116 route registrations / 102 unique URL paths on port 9077) and a complete CLI (102 subcommands under `--features sal` OR `--features sal-postgres`; 100 in the default build (post-#1389 L2 `RecoverPreviousSession` for cross-session context rehydration + #1443 `Expand` for the `ai-memory expand` query-expansion surface + #1598 `Reembed` for the `ai-memory reembed` vector-space migration surface + #1955 `Stop` for graceful daemon shutdown + #1978 `Watch` for the L3 filesystem-watcher capture daemon); SSOT pinned by `ai_memory::EXPECTED_CLI_SUBCOMMANDS_{DEFAULT,SAL}` + the mechanical `tests/cli_subcommand_count_invariant.rs` parity test) for direct interaction, scripting, and integration with any AI platform or tool.

---

## Features

### Core
- **MCP tool server** -- 106 advertised entries over stdio JSON-RPC at `--profile full` (105 callable tools + the always-on `memory_capabilities` bootstrap), compatible with any MCP client
- **Three-tier memory** -- short (6h TTL default), mid (7d TTL default), long (permanent) -- TTLs are configurable
- **Full-text search** -- SQLite FTS5 with ranked retrieval
- **Hybrid recall** -- FTS5 keyword + cosine similarity with adaptive blending: the semantic weight varies 0.50 (short content) → 0.15 (long content) because embeddings lose information on long text
- **6-factor recall scoring** -- FTS relevance + priority + access frequency + confidence + tier boost + recency decay
- **Pure recall** -- a recall writes nothing to `memories`; it appends one `recall_observations` ledger row ([#1953](https://github.com/alphaonedev/ai-memory-mcp/issues/1953)). Safe on a read replica, idempotent under retry.
- **TTL extension** -- a recorded access raises expiry (short +1h, mid +1d; floor-only, never earlier), applied by the fold job
- **Explicit promotion only** -- recall never changes a memory's tier or priority; `memory_promote` is the only verb that raises a tier and `update` changes priority (Boids item 1, vote `4d3ea1c5`)
- **Contradiction detection** -- warns when storing memories that conflict with existing ones
- **Deduplication** -- upsert on title+namespace, tier never downgrades
- **Confidence scoring** -- 0.0-1.0 certainty factored into ranking

### Organization
- **Namespaces** -- isolate memories per project (auto-detected from git remote)
- **Memory linking** -- typed relations: related_to, supersedes, contradicts, derived_from, reflects_on (recursive-learning Task 1/8), derives_from (WT-1-A atomisation), decomposes_into, depends_on, advances -- nine variants at v0.8.0
- **Consolidation** -- merge multiple memories into a single long-term summary
- **Auto-consolidation** -- group by namespace+tag, auto-merge groups above threshold
- **Contradiction resolution** -- mark one memory as superseding another, demote the loser
- **Forget by pattern** -- bulk delete by namespace + FTS pattern + tier
- **Source tracking** -- tracks origin: user, claude, hook, api, cli, import, consolidation, system
- **Agent identity (NHI)** -- every memory carries `metadata.agent_id` (claimed identity) with defense-in-depth immutability across update/dedup/import/sync/consolidate; filter `list`/`search` by agent
- **Tagging** -- comma-separated tags with filter support

### Interfaces
- **116 HTTP route registrations (102 unique URL paths)** -- full REST API on 127.0.0.1:9077 (works with any AI or tool). 94 of the 102 unique paths (107 of 116 registrations) are served on the PostgreSQL backend; the remaining 8 paths (Agent Skills) are fully fail-closed 501, and MCP-stdio is SQLite-only — see [Backend parity](#backend-parity).
- **102 CLI subcommands under `--features sal` OR `--features sal-postgres`** (100 in the default build) -- complete CLI with identical capabilities, including `ai-memory witness` (#10841), `ai-memory features` (#2676) and `ai-memory cost` (#3323)
- **106 advertised MCP entries** at `--profile full` (105 callable + `memory_capabilities`), **8 advertised at `--profile core`** (verified against `Profile::full().expected_tool_count()`) -- native integration for any MCP-compatible AI
- **Interactive REPL shell** -- recall, search, list, get, stats, namespaces, delete with color output
- **JSON output** -- `--json` flag on all CLI commands
- **Distributed coordination (v0.8.0 Pillar-1 + Pillar-2)** -- action DAG (`memory_action_*`), single-holder leases (`memory_lease_*`), Ed25519-signed signals (`memory_signal_*`), attested checkpoints (`memory_checkpoint_*`), parameterised routines (`memory_routine_*`), and the Goal/Plan/Step typed-cognition lifecycle. See [`docs/coordination.md`](docs/coordination.md).

### Operations
- **Multi-node sync** -- pull, push, or bidirectional merge between database files
- **Import/Export** -- full JSON roundtrip preserving memory links
- **Garbage collection** -- automatic background expiry every 30 minutes
- **Graceful shutdown** -- SIGTERM/SIGINT checkpoints WAL for clean exit
- **Health probe with a dated integrity verdict** -- `GET /api/v1/health` is a constant-time liveness check (the connection answers SQL; the FTS5 index is *reachable*) plus the **cached** verdict of a paced background FTS5 integrity check. It returns **503** whenever liveness fails or the cached verdict is a confirmed corruption. See [Health endpoint](#health-endpoint) for what the verdict does and does not prove.
- **Shell completions** -- bash, zsh, fish
- **Man page** -- `ai-memory man` generates roff to stdout
- **Time filters** -- `--since`/`--until` on list and search
- **Human-readable ages** -- "2h ago", "3d ago" in CLI output
- **Color CLI output** -- ANSI tier labels (red/yellow/green), priority bars, bold titles, cyan namespaces

### Quality
- **15,885 test attributes under `src/` and `tests/`** at commit `626f52a482ebf42afe029917442250d225e8e352` — **9,429** under `src/` (8,130 `#[test]` + 1,299 `#[tokio::test...]`) and **6,456** under `tests/` (3,806 `#[test]` + 2,650 `#[tokio::test...]`), grown from the v0.6.4-era ~2,400-test baseline. This is a source-attribute count, not executed-test evidence. Re-derivable in four commands:

```bash
rg -c --no-filename '^\s*#\[test\]'      src/   | awk '{s+=$1} END {print s}'   # 8130
rg -c --no-filename '^\s*#\[tokio::test' src/   | awk '{s+=$1} END {print s}'   # 1299
rg -c --no-filename '^\s*#\[test\]'      tests/ | awk '{s+=$1} END {print s}'   # 3806
rg -c --no-filename '^\s*#\[tokio::test' tests/ | awk '{s+=$1} END {print s}'   # 2650
```

  The `#[tokio::test` prefix (no closing bracket) is deliberate — it also counts `#[tokio::test(flavor = "multi_thread")]`, which is a test. This is a count of test *attributes*, not of test cases executed by any one `cargo test` invocation. Re-derive before citing; the numbers move every release.
- **Line coverage is held above the 90% workspace floor** enforced by `coverage/thresholds.toml` `[global].min_line_coverage`, plus a per-module floor for every module (see [Coverage Floor](#coverage-floor-hard-ci-gate)). Net-new v0.6.4 modules measured 100% (`sizes.rs`), 99.50% (`profile.rs`), 97.58% (`cli/audit.rs`), 97.05% (`cli/doctor.rs`), 92.56% (`handlers.rs`), 92.26% (`cli/install.rs`). v0.6.3.x baselines (1,809 / 93.08% and 1,886 / 93.84%) remain frozen on the [evidence page](https://alphaonedev.github.io/ai-memory-mcp/evidence.html); v0.6.4 metrics in the release notes and on the [test-hub campaign](https://github.com/alphaonedev/ai-memory-test-hub/blob/main/campaigns/v0.6.4.md). Empirical NHI discovery acceptance proven separately by the Discovery Gate (T1–T4 matrix vs. live xAI Grok 4.3, 6/6 PASS, **GATE GREEN**) — see the [Evidence Hub](https://alphaonedev.github.io/ai-memory-mcp/evidence/) (the `ai-memory-discovery-gate` Pages site is retired per #2034).
- **LongMemEval benchmark** -- on ICLR 2025 LongMemEval-S (500 questions, 6 categories), the **shipped binary** measures **96.4% R@5** on the pure FTS5 keyword tier — LLM-independent, fully local, zero API cost — and **96.8% R@5** on the semantic tier. Those come from `harness.py`, which drives one real `ai-memory recall` subprocess per question; it is the binary-faithful path. LLM query expansion with the current-generation Gemma 4 model measures **97.2% R@5 / 99.6% R@10 / 99.8% R@20** on the *shadow* harness (`harness_99.py`, which re-implements scoring outside the binary; cloud-API venue; the historical `gemma3:4b` 97.8% figure is retired as headline per [#1975](https://github.com/alphaonedev/ai-memory-mcp/issues/1975)). Binary-faithful and shadow numbers are comparable **within** a harness, never across. Full per-tier and per-category disclosure: [`benchmarks/longmemeval/results.md`](benchmarks/longmemeval/results.md).
- **MCP Prompts** -- `recall-first` and `memory-workflow` prompts teach AI clients to use memory proactively
- **TOON-default** -- recall/list/search responses use TOON compact by default. TOON eliminates repeated field names; on the pinned 5-memory fixture in `src/toon.rs` the compact form is mechanically held **below 65% of JSON bytes** (`test_toon_size_invariant_5_memories_under_threshold`). The 1,600/626/336-byte figures quoted elsewhere are a single illustrative 3-memory example, not a guaranteed ratio.
- **Criterion benchmarks** -- insert, recall, search at 1K scale
- **GitHub Actions CI/CD** -- fmt, clippy, test, build on Ubuntu + macOS, release on tag

### Coverage Floor (hard CI gate)
The `Per-Module Coverage Thresholds` job (`.github/workflows/coverage.yml`) is the coverage gate. It re-asserts two invariants on every PR over the `--features sal,sal-postgres --lib --tests --workspace` sweep (live PG + AGE + pgvector): a **global line floor** (`coverage/thresholds.toml` `[global].min_line_coverage`, >= 90%, the catastrophic-regression backstop) and a **per-module floor** for every module, so no single module can quietly slide while the workspace average stays high. A PR that drops any module — or the workspace total — below its floor is blocked from merging; thresholds rise across releases and never fall without explicit operator approval. (The redundant `Code Coverage` job in `ci.yml` was removed in #1993 — it duplicated this gate and timed out mid-generation.)

### Token-Budget Check (advisory CI check, v0.7 C5)
The `token-budget` workflow runs on every PR and reports three cl100k_base-measured invariants. **It is advisory** — the branch-protection mirror for `release/v1.0.0` declares no token-budget context, so a red run is a signal to fix, not a merge stop. The three invariants:

- **Per-tool ceiling of 1500 tokens** -- no single MCP tool's serialized schema (name + description + inputSchema) may exceed 1500 cl100k_base tokens.
- **Full-profile honest range (5K-8K)** -- the v0.6.4 backstop, kept in place to detect pathological shrinkage (accidentally dropping tools).
- **Full-profile hard ceiling (v0.7 C5, raised post-D1.6/D1.7)** -- the trimmed `tools/list` payload under `--profile full` may not exceed **8,310** cl100k_base tokens in the workflow (`.github/workflows/token-budget.yml`, dated bumps 6500 -> 6650 -> 6750 -> 7650 -> 7760 -> 8110 -> 8230 -> 8310; the last two raises cover #3323 `memory_cost` and #10646 `memory_corroborate`). The `cargo test` twin holds a deliberately looser backstop of **11,000** (`TRIMMED_FULL_PROFILE_CEILING_TOKENS` in `tests/token_budget_guard.rs`) — the workflow number is the binding one. ( the original C5 target was 3500 against the pre-D1.6 hand-coded schemas — the schemars-derived D1.6/D1.7 expansion raised the pinned ceiling). C2 (split docs field), C3 (collapse repeated schema boilerplate), and C4 (hide rarely-used optional params) drove the original compaction; this gate forces future PRs that grow the surface to claw back budget elsewhere. Inspect `ai-memory doctor --tokens --raw-table` to see per-tool costs. See [`.github/workflows/token-budget.yml`](.github/workflows/token-budget.yml) and [`docs/v0.7/schema-compaction-audit.md`](docs/v0.7/schema-compaction-audit.md).

### ML and LLM Dependencies (semantic tier+)
- **candle-core, candle-nn, candle-transformers** -- Hugging Face Candle ML framework for native Rust inference
- **hf-hub** -- download models from Hugging Face Hub
- **tokenizers** -- Hugging Face tokenizers for text preprocessing
- **instant-distance** -- approximate nearest neighbor search
- **reqwest** -- HTTP client for LLM-backend communication (smart/autonomous tiers — any provider per #1067: Ollama, xAI, OpenAI, Anthropic, Gemini, Mistral, Groq, Together, Cerebras, OpenRouter, Fireworks, LMStudio, vLLM, llama.cpp server)

---

## Architecture

<p align="center">
  <img src="docs/architecture.svg" alt="ai-memory architecture diagram" width="900">
</p>

---

## Benchmark

<p align="center">
  <img src="docs/benchmark.svg" alt="LongMemEval benchmark results" width="820">
</p>

Evaluated on the [ICLR 2025 LongMemEval-S](benchmarks/longmemeval/) dataset (500 questions, 6 categories). Against the **shipped binary**, the pure FTS5 keyword tier measures **96.4% R@5** — LLM-independent, fully local, zero cloud API calls, zero cost — and the semantic tier **96.8%**. LLM query expansion (smart tier) measures **97.2% R@5** with the current-generation Gemma 4 model, on the shadow harness and at a cloud-API venue.

> **Keyword figures measured on the v1.0.0 binary (2026-08-11, [#2888](https://github.com/alphaonedev/ai-memory-mcp/issues/2888)).** The binary-faithful keyword tier (**96.4% R@5 / 98.4% R@10 / 99.6% R@20**, 500 questions) was re-measured on the v1.0.0 release binary (commit `811ce105`) via `harness.py`, so the published keyword number is measured on the product it is claimed for rather than carried over from the original v0.7.0 run. It reproduces the v0.7.0 keyword figures **exactly at R@5/R@10** and by one additional question at R@20 (99.4%→99.6%); the FTS5 keyword recall pipeline is materially unchanged. The `semantic` / `autonomous` and shadow LLM-expanded numbers remain their v0.7.0 measurements — see [`benchmarks/longmemeval/results.md`](benchmarks/longmemeval/results.md).

> **The table and prose in this section are the published numbers.** If the image above shows **97.0% R@5** or **232 q/s**, you are looking at a stale render of `docs/benchmark.svg` — neither figure was produced by the shipped binary; both came from Python shadow harnesses. The binary-faithful keyword row is **96.4% R@5** (482/500) at **1.2 q/s** (`harness.py`).

> **Benchmark-model note (updated 2026-07-10, [#1975](https://github.com/alphaonedev/ai-memory-mcp/issues/1975) ruling):** the historical 97.8% R@5 smart-tier figure was measured with **Gemma 3 4B** (still the *compiled* default expansion model) and is retired as the headline. The published current-generation anchor is the measured **OpenRouter Gemma 4** run: **97.2% R@5 / 99.6% R@10 / 99.8% R@20** (2026-05-31, 500 questions, 0 expansion failures). No local-Ollama Gemma-4 number exists — the reference benchmark host is CPU-only, where a valid full-protocol local run is infeasible (see [#1983](https://github.com/alphaonedev/ai-memory-mcp/issues/1983)); a local GPU re-run stays open post-v1.0. The **keyword-tier 96.4% R@5 is LLM-independent** and unaffected by this ruling — note it is a *binary-faithful* number and the 97.2% anchor is a *shadow-harness* number, so the two are not directly comparable.

| Tier | R@5 | Harness | Dependencies |
|------|-----|---------|-------------|
| **keyword** | **96.4%** | binary-faithful (`harness.py`) | None |
| **semantic** | **96.8%** | binary-faithful (`harness.py`) | Embedding model (~100 MB) |
| **autonomous** | **95.8%** | binary-faithful (`harness.py`) | Embedding model + cross-encoder reranker |
| **smart** (keyword + LLM query expansion) | **97.2%** (Gemma 4, cloud-API venue; historical `gemma3:4b` 97.8% retired per [#1975](https://github.com/alphaonedev/ai-memory-mcp/issues/1975)) | **shadow** (`harness_99.py` — re-implements scoring outside the binary) | Any LLM backend (e.g. local Ollama + Gemma; or xAI Grok 4.3, OpenAI gpt-5, Anthropic Claude Opus 4.7, Gemini, etc. post-[#1067](https://github.com/alphaonedev/ai-memory-mcp/issues/1067)) |

**Read the `autonomous` row.** On this dataset the cross-encoder reranker measures *below* both the semantic tier and the keyword baseline at every K. LongMemEval-S is lexical-match-heavy; paying for embeddings + rerank buys nothing here. We publish the row because a benchmark table that silently drops its worst tier is not a benchmark table.

**Throughput — read the harness, not the number.** Three figures are in circulation and they measure three different programs; only one of them runs the shipped binary. Source: `docs/DEVELOPER_GUIDE.md` §LongMemEval, whose rows cross-check against their own elapsed times (q/s × elapsed ≈ 500 questions in every row — which is exactly what makes them auditable).

| Harness | What it actually runs | Elapsed (500 q) | q/s |
|---|---|---:|---:|
| `harness.py` | **the shipped binary** — one `ai-memory recall` subprocess per question | 414 s | **1.2** |
| `harness_fast.py` | single-process native Python + SQLite, no subprocesses | 8.8 s | 57 |
| `harness_99.py --no-expand` | parallel FTS5, 10 cores, in-process | 2.2 s | 232 |

**The 1.2 q/s is subprocess-spawn-dominated, not recall-dominated — and no real integrator pays it.** ~830 ms per question is the cost of forking a fresh `ai-memory` process, opening the database, resolving configuration and tearing the whole thing down again, **once per query**. That is a property of the benchmark harness's shape, not of the recall path. An MCP client holds one long-lived stdio process and an HTTP client holds one daemon; both issue N queries against a process that started once, and neither pays a per-query spawn. For the latency an integrator actually sees, use the hot-path budgets in [Performance budgets](#performance-budgets) (`memory_recall` hot, depth=1: p95 < 50 ms) — not any row in this table. Equally, **232 q/s is not a product number**: it is a 10-core parallel Python reimplementation of FTS5 scoring that never loads the Rust ranker at all.

### Performance budgets

Every release ships **published p95/p99 budgets** for hot-path operations, and
`ai-memory bench` checks each measured p95 against its budget with a **10 %
tolerance** — `P95_TOLERANCE = 1.10` in [`src/bench.rs`](src/bench.rs). That
tolerance is real and mechanically pinned.

**The Bench workflow is advisory. It is not a merge gate.**
[`.github/workflows/bench.yml`](.github/workflows/bench.yml) says so in its own
header — *"Bench is advisory (not in required-status-checks)"* — and
`scripts/qc-allowlists/required-contexts-release.txt` contains no bench entry.
A budget miss exits the job non-zero and produces a red advisory report; it
**cannot block a merge**. The workflow also carries
`paths-ignore: ['docs/**','**/*.md']`, so a docs-only PR never runs it. Treat
this table as a published budget *report*, not an enforcement contract.

Targets are calibrated for M4 reference hardware; full table and methodology in
[`PERFORMANCE.md`](PERFORMANCE.md). For `v1.0.1` bare-metal SQLite, PostgreSQL 19.0 + AGE + pgvector (`3.84 ms` P95 macOS / `17.27 ms` P95 Linux 10K recall at `100% R@5`),
and Batman Mode (`asi-hard`) tuning plus 100% reproducible peer-review replay commands, see the
[Performance Tuning Guide](docs/guides/performance-tuning.md)
([HTML](https://alphaonedev.github.io/ai-memory-mcp/performance-tuning.html)) and the
[Reproducible Benchmark Suite](docs/benchmarks/v1.0.0-ga-benchmark-suite.md)
([HTML](https://alphaonedev.github.io/ai-memory-mcp/benchmarks.html)). Two caveats that belong next to the numbers:
rows marked *[advisory]* have **no `Operation` variant in `src/bench.rs`** and
are therefore never measured by `ai-memory bench` at all; and on macOS the
effective pass bar is **3× the published budget**
(`MACOS_BUDGET_MULT = 3.0` in `src/bench.rs`), so a macOS run that "passes"
may be up to 3.3× the number in this table once the 10 % tolerance is applied.

| Operation | Target p95 | Target p99 |
|---|---|---|
| `memory_session_start` (Claude Code hook) | < 100 ms *[advisory]* | < 200 ms *[advisory]* |
| `memory_store` (no embedding) | < 20 ms | < 50 ms |
| `memory_search` (FTS5) | < 100 ms | < 250 ms |
| `memory_recall` (hot, depth=1) | < 50 ms | < 150 ms |
| `memory_kg_query` (depth ≤ 3) | < 100 ms | < 250 ms |
| `memory_kg_query` (depth ≤ 5) | < 250 ms | < 500 ms |
| `memory_kg_timeline` | < 100 ms | < 250 ms |

Run the same workload locally:

```sh
ai-memory bench                      # human-readable table
ai-memory bench --json               # machine-parseable
```

Substrate is unchanged across v0.6.3.x → v0.6.4 (the `quiet-tools` release ships a smaller default tool surface, not a different hot-path). p99 targets here remain informational pending the next dedicated soak window; latest soak evidence is on the [Evidence Hub](https://alphaonedev.github.io/ai-memory-mcp/evidence/) (the `ai-memory-test-hub` Pages site is retired per #2034).

---

## Integration Methods

### MCP (Primary -- for MCP-compatible AI platforms)

MCP is the recommended integration. Your AI gets **8 entries advertised by default** — the 7 Core-family memory tools (the original 5 + `memory_load_family` + `memory_smart_load`) plus the always-on `memory_capabilities` bootstrap — with zero glue code. The other 96 callable tools (106 advertised entries at `--profile full` — verified against `Profile::full().expected_tool_count()` and pinned by `const_count_matches_full_profile` in `crates/ai-memory-engine/src/registry.rs`) remain reachable via `--profile graph|admin|power|full` or runtime expansion through `memory_capabilities --include-schema family=<name>`. Configure the MCP server in your AI platform's config:

```json
{
  "mcpServers": {
    "memory": {
      "command": "ai-memory",
      "args": ["--db", "~/.claude/ai-memory.db", "mcp"]
    }
  }
}
```

### HTTP API (Universal -- for any AI or tool)

Start the HTTP server for REST API access. Any AI, script, or automation that can make HTTP calls can use this:

```bash
ai-memory serve   # TLS only (#3705): first boot generates <key_dir>/tls/ and renews it (#3709)
# 116 REST route registrations (102 unique URL paths) at https://127.0.0.1:9077/api/v1/
```

### CLI (Universal -- for scripting and direct use)

The CLI works standalone or as a building block for AI integrations that run shell commands:

```bash
ai-memory store --tier long --title "Architecture decision" --content "We use PostgreSQL"
ai-memory recall "database choice"
ai-memory search "PostgreSQL"
```

---

## Feature Tiers

ai-memory supports 4 feature tiers, selected at startup with `ai-memory mcp --tier <tier>`. Higher tiers add ML capabilities at the cost of disk and RAM:

| Tier | Recall Method | Extra Capabilities | Approx. Overhead |
|------|---------------|-------------------|-----------------|
| **keyword** | FTS5 only | Baseline surface (106 entries at `--profile full`; default `--profile core` advertises 8) — tier gates models/features, NOT the advertised tool surface | 0 MB |
| **semantic** | FTS5 + cosine similarity (hybrid) | MiniLM-L6-v2 embeddings (384-dim), HNSW index — same surface (106 entries at `--profile full`) | ~256 MB |
| **smart** | Hybrid + LLM query expansion | + nomic-embed-text (768-dim) + LLM-backed `memory_expand_query`, `memory_auto_tag`, `memory_detect_contradiction`, 106-entry surface at `--profile full`. LLM provider is operator-selected via `AI_MEMORY_LLM_BACKEND` ([#1067](https://github.com/alphaonedev/ai-memory-mcp/issues/1067)) — local Ollama, xAI, OpenAI, Anthropic, Gemini, Mistral, Groq, Together, Cerebras, OpenRouter, Fireworks, LMStudio, vLLM, or llama.cpp. | ~1 GB (local Ollama) / ~0 GB (remote API) |
| **autonomous** | Hybrid + LLM expansion + cross-encoder reranking | + neural cross-encoder (ms-marco-MiniLM), memory reflection, 106-entry surface at `--profile full`. Same LLM-provider freedom as smart tier. | ~4 GB (local Ollama) / ~3 GB (remote LLM, local cross-encoder only) |

### Capability Matrix

Every capability mapped to its minimum tier. Each tier includes all capabilities from the tiers below it.

| Capability | keyword | semantic | smart | autonomous |
|-----------|---------|----------|-------|------------|
| **Search & Recall** | | | | |
| FTS5 keyword search | Yes | Yes | Yes | Yes |
| Semantic embedding (cosine similarity) | -- | Yes | Yes | Yes |
| Hybrid recall (FTS5 + cosine, adaptive 0.50→0.15 semantic weight by content length) | -- | Yes | Yes | Yes |
| HNSW nearest-neighbor index | -- | Yes | Yes | Yes |
| LLM query expansion (`memory_expand_query`) | -- | -- | Yes | Yes |
| Neural cross-encoder reranking | -- | -- | -- | Yes |
| **Memory Management** | | | | |
| Store, update, delete, promote, link | Yes | Yes | Yes | Yes |
| Manual consolidation | Yes | Yes | Yes | Yes |
| Auto-consolidation (LLM summary) | -- | -- | Yes | Yes |
| Auto-tagging (`memory_auto_tag`) | -- | -- | Yes | Yes |
| Contradiction detection (`memory_detect_contradiction`) | -- | -- | Yes | Yes |
| Autonomous memory reflection | -- | -- | -- | Yes |
| **Models** | | | | |
| Embedding model | -- | MiniLM-L6-v2 (384d) | nomic-embed-text (768d) | nomic-embed-text (768d) |
| Embedding backend override ([#1598](https://github.com/alphaonedev/ai-memory-mcp/issues/1598)) | -- | any: local Ollama, API vendor alias, or self-hosted OpenAI-compatible (`[embeddings].backend` / `AI_MEMORY_EMBED_*`) | same | same |
| LLM | -- | -- | operator-selected (#1067) — default `gemma3:4b` local; remote endpoints carry no local footprint | operator-selected (#1067) — default `gemma3:4b` local; remote endpoints carry no local footprint |
| **Resources** | | | | |
| RAM | 0 MB | ~256 MB | ~1 GB | ~4 GB |
| External dependencies | None | None | LLM backend (Ollama / xAI / OpenAI / Anthropic / Gemini / Mistral / Groq / Together / Cerebras / OpenRouter / Fireworks / LMStudio / vLLM / llama.cpp — #1067) | LLM backend (same choices as smart) |
| MCP tools exposed (at `--profile full`) [^tools] | 106 | 106 | 106 | 106 |

[^tools]: MCP tool surface is orthogonal to recall tier — every tier sees the same 106 advertised entries at `--profile full` (105 callable tools + the always-on `memory_capabilities` bootstrap). The default `--profile core` advertises **8** at boot regardless of tier, counted the same way: the 7 Core-family tools plus that same bootstrap entry; the other 98 callable tools are listed by `memory_capabilities` but are callable only after restarting the server with a wider `--profile` (no runtime call loads tools). Both numbers on this page are *advertised entries*, so 8 and 106 are directly comparable. What tier gates is models (embedder, cross-encoder, LLM) and feature behaviour (cosine similarity, LLM expansion, reranking), not the advertised tool count. Pinned by `Profile::full().expected_tool_count()` + `const_count_matches_full_profile` in `crates/ai-memory-engine/src/registry.rs`.

**Semantic tier** (default) bundles the Candle ML framework and downloads the all-MiniLM-L6-v2 model on first run (~90 MB). **Smart** and **autonomous** tiers require an LLM backend — post-[#1067](https://github.com/alphaonedev/ai-memory-mcp/issues/1067) (v0.7.0) that can be local ([Ollama](https://ollama.com), LMStudio, vLLM, llama.cpp server) or any OpenAI-compatible remote endpoint (xAI, OpenAI, Anthropic via OpenAI shim, Google Gemini, Mistral, Groq, Together, Cerebras, OpenRouter, Fireworks). Selection is by `AI_MEMORY_LLM_BACKEND` env var; per-vendor API keys via `XAI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` / / / etc. or the canonical `AI_MEMORY_LLM_API_KEY`.

**Tiers do not choose tools — and post-[#1067](https://github.com/alphaonedev/ai-memory-mcp/issues/1067) (v0.7.0), tiers do not choose LLM vendors either.** The `--tier` flag selects recall capabilities and model requirements. The `--profile` flag determines the tools advertised and callable in this server session. `memory_capabilities` describes available families and schemas; it does not load additional tools. Restart the server with the desired profile to change the callable surface. The LLM backend + model are independently configurable via `AI_MEMORY_LLM_BACKEND` + `AI_MEMORY_LLM_MODEL` env vars (or via the canonical `[llm]` section in `~/.config/ai-memory/config.toml` — see [docs/CONFIG_SCHEMA.md](docs/CONFIG_SCHEMA.md) for the v0.7.x enterprise schema and the migration tool). For example, run autonomous tier with `--profile full` (the 106-entry surface at that profile + reranker; the default `--profile core` advertises 8) against xAI Grok 4 via the OpenAI-compatible alias:

```bash
# Quick path: env vars
export AI_MEMORY_LLM_BACKEND=xai
export AI_MEMORY_LLM_MODEL=grok-4.3
export XAI_API_KEY=xai-…   # or AI_MEMORY_LLM_API_KEY
ai-memory mcp --tier autonomous --profile full
```

```toml
# Enterprise path: ~/.config/ai-memory/config.toml (v0.7.x schema v2, #1146)
schema_version = 2
tier = "autonomous"

[llm]
backend     = "xai"
model       = "grok-4.3"
base_url    = "https://api.x.ai/v1"
api_key_env = "XAI_API_KEY"          # mutually exclusive with api_key_file;
                                     # inline `api_key = "..."` is REJECTED.
```

```toml
# Legacy v0.6.x shape — still works, deprecation WARN at load; run
# `ai-memory config migrate` to upgrade in place.
tier = "autonomous"
llm_model = "gemma3:4b"   # default Ollama model at v0.7.0
```

The `--tier` flag **must** be passed in the MCP args -- the `config.toml` tier setting is not used when the server is launched by an AI client.

```bash
# Semantic is the default tier
ai-memory mcp

# Keyword -- FTS5 only, no models
ai-memory mcp --tier keyword

# Semantic -- hybrid recall with embeddings (explicit)
ai-memory mcp --tier semantic

# Smart -- adds LLM-powered query expansion, auto-tagging, contradiction detection
ai-memory mcp --tier smart

# Autonomous -- adds cross-encoder reranking
ai-memory mcp --tier autonomous
```

The `memory_capabilities` tool reports the active tier, loaded models, and available capabilities at runtime.

---

## MCP Tools

These 106 tools (full profile; canonical count via `Profile::full().expected_tool_count()` in [`crates/ai-memory-core/src/profile.rs`](crates/ai-memory-core/src/profile.rs)) are available to any MCP-compatible AI when configured as an MCP server (the v0.6.4-frozen evidence page lists the 63-tool baseline; the table below documents the core subset most clients use day-to-day):

| Tool | Description |
|------|-------------|
| `memory_store` | Store a new memory (deduplicates by title+namespace, reports contradictions) |
| `memory_recall` | Recall memories relevant to a context (fuzzy OR search, ranked by 6 factors; optional `min_score` finite `f64 >= 0.0` cutoff in `v1.0.1`, `#10741`) |
| `memory_search` | Search memories by exact keyword match (AND semantics) |
| `memory_list` | List memories with optional filters (namespace, tier, tags, date range) |
| `memory_get` | Get a specific memory by ID with its links |
| `memory_update` | Update an existing memory by ID (partial update) |
| `memory_delete` | Delete a memory by ID |
| `memory_promote` | Promote a memory to long-term (permanent, clears expiry) |
| `memory_forget` | Bulk delete by pattern, namespace, or tier |
| `memory_link` | Create a typed link between two memories |
| `memory_get_links` | Get all links for a memory |
| `memory_consolidate` | Merge multiple memories into one long-term summary |
| `memory_stats` | Get memory store statistics |
| `memory_capabilities` | Report active feature tier, loaded models, and available capabilities |
| `memory_expand_query` | Use LLM to expand search query into related terms (smart+ tier) |
| `memory_auto_tag` | Use LLM to auto-generate tags for a memory (smart+ tier) |
| `memory_detect_contradiction` | Use LLM to check if two memories contradict (smart+ tier) |
| `memory_archive_list` | List archived memories (with optional namespace/tier/tag filters) |
| `memory_archive_restore` | Restore an archived memory back to the active store |
| `memory_archive_purge` | Permanently delete archived memories matching filters |
| `memory_archive_stats` | Get archive statistics (counts by tier, namespace, age) |

---

## HTTP API

116 route registrations / 102 unique URL paths on `127.0.0.1:9077`. Start with `ai-memory serve`. The table below shows the most commonly used REST endpoints; see [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) for the full surface (governance, federation, subscriptions, knowledge-graph, quotas, approvals SSE).

> **Security:** The HTTP server binds to 127.0.0.1 and ships with no authentication configured by default; CORS is deny-by-default (no origin is allowed). Set `api_key` in `config.toml` to require the `x-api-key` header on every request, and set `AI_MEMORY_REQUIRE_API_KEY=1` to hard-refuse keyless startup (#1458). **Breaking at v1.0.0:** the legacy `?api_key=` query-string credential is **no longer accepted** ([#2032](https://github.com/alphaonedev/ai-memory-mcp/issues/2032) L1) — it soaked a deprecation WARN from v0.7.0 (#1574) and is now header-only. A client still sending `?api_key=` gets a 401; move the credential to the `x-api-key` header. Do not expose to the network without authentication; `ai-memory serve` serves HTTPS/TLS only (zero-plaintext `#3705`/`#3709`: local auto-CA on singleton, operator-supplied `--tls-cert`/`--tls-key` or `ai-memory tls import` on enterprise shapes).

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/health` | Liveness + cached FTS5-integrity verdict; **503** on failure. See [Health endpoint](#health-endpoint) |
| GET | `/api/v1/memories` | List memories (supports namespace, tier, tags, since, until, limit) |
| POST | `/api/v1/memories` | Create a memory |
| POST | `/api/v1/memories/bulk` | Bulk create memories (with limits) |
| GET | `/api/v1/memories/{id}` | Get a memory by ID |
| PUT | `/api/v1/memories/{id}` | Update a memory by ID |
| DELETE | `/api/v1/memories/{id}` | Delete a memory by ID |
| POST | `/api/v1/memories/{id}/promote` | Promote a memory to long-term |
| GET | `/api/v1/search` | AND keyword search |
| GET | `/api/v1/recall` | Recall by context (GET with query params; supports optional `min_score`, `#10741`) |
| POST | `/api/v1/recall` | Recall by context (POST with JSON body; supports optional `min_score`, `#10741`) |
| POST | `/api/v1/forget` | Bulk delete by pattern/namespace/tier |
| POST | `/api/v1/consolidate` | Consolidate memories into one |
| POST | `/api/v1/links` | Create a link between memories |
| GET | `/api/v1/links/{id}` | Get links for a memory |
| GET | `/api/v1/namespaces` | List all namespaces |
| GET | `/api/v1/stats` | Memory store statistics |
| POST | `/api/v1/gc` | Trigger garbage collection |
| GET | `/api/v1/export` | Export all memories + links as JSON |
| POST | `/api/v1/import` | Import memories + links from JSON |
| GET | `/api/v1/archive` | List archived memories (with optional filters) |
| POST | `/api/v1/archive/{id}/restore` | Restore an archived memory to the active store |
| DELETE | `/api/v1/archive` | Purge archived memories matching filters |
| GET | `/api/v1/archive/stats` | Archive statistics (counts by tier, namespace, age) |

### Health endpoint

`GET /api/v1/health` answers in constant time and returns **503** whenever the liveness probe fails **or** the cached integrity verdict is a confirmed corruption (`health_status_code`, `crates/ai-memory-http/src/transport.rs`).

**What it proves per request:** the connection answers SQL, and the FTS5 index is *reachable* — module registered, shadow tables readable, one bounded `MATCH`. Reachable is not verified.

**What it does not prove per request:** that the FTS5 index agrees with the `memories` table. Since [#2579](https://github.com/alphaonedev/ai-memory-mcp/issues/2579) that deep `'integrity-check'` runs on its own background connection on a jittered cadence — `AI_MEMORY_FTS_INTEGRITY_INTERVAL_SECS`, **default 21600 s (6 hours)**; `0` disables it — and `/health` renders the *cached* verdict under `fts_integrity` (`status`, `checked_at`, `interval_secs`):

| `fts_integrity.status` | Meaning | HTTP |
|---|---|---|
| `ok` | The last completed check found no corruption; `checked_at` says when | 200 |
| `failed` | Confirmed `SQLITE_CORRUPT` | **503** |
| `pending` | No check has completed yet in this process — no assertion, not a pass | 200 |
| `stale` | The last `ok` is older than 3 intervals; the checker stopped running — no assertion, not a pass | 200 |
| `disabled` | The cadence is `0` — no assertion, not a pass | 200 |

**If you wire `/health` as a corruption detector, read `fts_integrity.checked_at`, not just the HTTP status.** At the default cadence the integrity assertion can be up to six hours old. Only a *confirmed* corruption 503s: `pending` / `stale` / `disabled` are deliberately "no assertion" so a rolling fleet restart is not deadlocked before any node has completed its first background pass. `ai-memory doctor` runs the same deep check on demand. The body also carries `version`, `embedder_ready`, `federation_enabled` and `checks.{connection,fts_index}`.

### Backend parity

ai-memory ships two production storage backends. They are **not** one identical API, and the difference is worth knowing before you pick Postgres.

- **HTTP surface.** `postgres_endpoint_supported()` (`crates/ai-memory-http/src/postgres_gate/route_allowlist.rs`) is an explicit allowlist. **94 of the 102 unique production HTTP paths (107 of 116 route registrations) are served on the PostgreSQL backend; the remaining 8 paths are fully fail-closed — every HTTP method returns a uniform `501 NOT IMPLEMENTED`, never a silent read/write against the wrong database.** The gate FAILS CLOSED by design: an un-migrated handler can never reach the empty in-memory scratch SQLite the daemon opens against `--db`, so the worst case on Postgres is a 501, never data corruption. The unsupported set is the Agent Skills surface (`/api/v1/skill/*`, 8 paths mirroring the 9 `memory_skill_*` tools). `#10830` (`ARCH-03`) ported `/api/v1/share`, `memory_rule_list`, `memory_check_agent_action`, `memory_subscription_dlq_list`, and `memory_subscription_replay` onto PG SAL and added 5 PG-supported coordination routes (`/api/v1/actions/frontier`, `/api/v1/leases*`). All 5 new `#10646` Boid Poisoning routes (`GET /api/v1/cost`, `POST /api/v1/memories/detect-contradiction`, `POST /api/v1/memories/{id}/corroborate`, `POST /api/v1/admin/quarantine/{id}/release-subtree`, and `GET`/`POST /api/v1/admin/record-stop`) are **PG-supported**. The legacy `/api/v1/find_paths` alias, `memory_smart_load`, `memory_calibrate_confidence` and `memory_atomise` are **supported** as of [#3064](https://github.com/alphaonedev/ai-memory-mcp/issues/3064) lane L-PGP; the alias is wired to the same `handlers::kg_find_paths` handler as `/api/v1/kg/find_paths` (as are `kg_query` / `kg_invalidate` / `kg_timeline` across all 9 relations). As of [#3064](https://github.com/alphaonedev/ai-memory-mcp/issues/3064), `memory_verify`, `memory_replay`, `memory_export_reflection`, and `memory_dependents_of_invalidated` SAL-dispatch on Postgres and are **no longer** in the unsupported set. Core CRUD, recall, search, links, KG, archive, share, governance rules/checks, subscription DLQ/replay, federation sync, coordination, Boid containment, cost observability, and governance writes are all in the supported set.
- **Swarm-cascade containment & Boid Poisoning parity across SQLite and PostgreSQL 19.0** (#3926, #3266, #10646). `memory_swarm_rewind` (#3322) runs on BOTH backends through `POST /api/v1/memory_swarm_rewind` **and** `ai-memory swarm-rewind --store-url <PG_URL>` (with 256-hop lineage, `truncated: bool`, opt-in `include_recall_consumers: bool`, and `--auto-freeze-routines`; only the stdio MCP tool stays SQLite-only). Atomic subtree decontamination runs on BOTH backends via `POST /api/v1/admin/quarantine/{id}/release-subtree` and `ai-memory quarantine release <id> --subtree --store-url <PG_URL>` (with optional `--operator-key`). Live cost rollups run on BOTH backends via `GET /api/v1/cost`, `ai-memory cost --store-url <PG_URL>`, MCP `memory_cost`, and 6 Prometheus `ai_memory_cost_*` gauges (#3323). Automatic `Contaminated` stamping (#3324 / `AI_MEMORY_AUTO_CONTAMINATE_LINKS`) and `kg_invalidate --cascade` run symmetrically across SQLite (MCP/HTTP/CLI) and PostgreSQL HTTP. Automated `[swarm_guard]` circuit breakers, `[corroboration]` multi-writer/distinct-model gating, calibrated `[decision]` contradiction conservation (`conserve_contradiction_pg`), and signed cross-node `SignedRewindIntent` / `SignedFleetRecordStop` (`GET`/`POST /api/v1/admin/record-stop`, `ai-memory stop --freeze-reads --fleet`) ship on BOTH backends.
- **MCP stdio is SQLite-only** (#1675/n24). `--store-url` is wired on `serve`, `curator`, `cost`, `swarm-rewind`, `quarantine`, and `stop`; `ai-memory mcp` always opens a local rusqlite connection. **A Postgres deployment cannot use the stdio MCP path this README's integration story is built on** — it serves MCP clients through the HTTP daemon (or an MCP-over-HTTP proxy) instead. That is the supported workaround, not a defect, but it changes your client configuration: MCP clients point at the daemon, not at a `command: ai-memory … mcp` stanza.

Both statements are mechanically checkable and pinned against regression: `postgres_endpoint_supported` is the allowlist, `EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT` (`src/lib.rs`) is the denominator (102), and `tests/pg_supported_route_inventory_gate_2799.rs` freezes the exact 94-supported / 8-fully-501 inventory so a silent drift between the router and the allowlist fails CI.

---

## CLI Commands

101 top-level subcommands under `--features sal` OR `--features sal-postgres` (99 in the default build; the 2-variant gap is `Migrate` + `SchemaInit`, both gated `#[cfg(feature = "sal")]` per `src/daemon_runtime.rs::Command::{Migrate,SchemaInit}`; was 40 at v0.6.4). Run `ai-memory <command> --help` for details on any command, or `ai-memory --help` for the full list.

| Command | Description |
|---------|-------------|
| `mcp` | Run as MCP tool server over stdio (primary integration path) |
| `serve` | Start the HTTP daemon on port 9077 |
| `store` | Store a new memory (deduplicates by title+namespace) |
| `update` | Update an existing memory by ID |
| `recall` | Fuzzy OR search with ranked results (supports `--tier` for hybrid recall and optional `--min-score <f64>` relevance floor in `v1.0.1`, `#10741`). **Pure** — writes nothing to `memories`; the access is ledgered and applied later by the fold job. Pipeline caps results at 50 per request. |
| `search` | AND search for precise keyword matches. |
| `get` | Retrieve a single memory by ID (includes links) |
| `list` | Browse memories with filters (namespace, tier, tags, date range). Capped at 1000 items per request (`LIST_MAX_LIMIT`; HTTP list/bulk additionally honour `AI_MEMORY_MAX_PAGE_SIZE`). |
| `delete` | Delete a memory by ID |
| `promote` | Promote a memory to long-term (clears expiry) |
| `forget` | Bulk delete by pattern + namespace + tier |
| `link` | Link two memories. All 9 relations are accepted: `related_to`, `supersedes`, `contradicts`, `derived_from`, `reflects_on`, `derives_from`, `decomposes_into`, `depends_on`, `advances` (`derived_from` = N→1 consolidation-merge, `derives_from` = 1→N atomisation-split — opposite directions). An unknown value is rejected. |
| `consolidate` | Merge multiple memories into one long-term summary |
| `resolve` | Resolve a contradiction: mark winner, demote loser |
| `shell` | Interactive REPL with color output |
| `sync` | Sync memories between two database files (pull/push/merge) |
| `auto-consolidate` | Group memories by namespace+tag, merge groups above threshold |
| `gc` | Run garbage collection on expired memories |
| `stats` | Overview of memory state (counts, tiers, namespaces, links, DB size) |
| `namespaces` | List all namespaces with memory counts |
| `export` | Export all memories and links as JSON |
| `import` | Import memories and links from JSON (stdin) |
| `completions` | Generate shell completions (bash, zsh, fish) |
| `man` | Generate roff man page to stdout |
| `mine` | Import memories from historical conversations (Claude, ChatGPT, Slack exports) |
| `archive` | Manage the memory archive (list, restore, purge, stats) |

The top-level `ai-memory` binary also accepts global flags:

| Flag | Description |
|------|-------------|
| `--db <path>` | Database path (default: `ai-memory.db`, or `$AI_MEMORY_DB`) |
| `--json` | JSON output on all commands (machine-parseable output) |

The `store` subcommand accepts additional flags:

| Flag | Description |
|------|-------------|
| `--source` / `-S` | Who created this memory (user, nhi, hook, api, cli, import, consolidation, system). Default: `cli`. "claude" accepted for back-compat per src/validate.rs::VALID_SOURCES |
| `--expires-at` | RFC3339 expiry timestamp |
| `--ttl-secs` | TTL in seconds (alternative to `--expires-at`) |

The `mcp` subcommand accepts an additional flag:

| Flag | Description |
|------|-------------|
| `--tier <keyword\|semantic\|smart\|autonomous>` | Feature tier (default: `semantic`). See [Feature Tiers](#feature-tiers). |

---

## Recall Scoring

Every recall query ranks memories by 6 factors:

```
score = (fts_relevance * -1)
      + (priority * 0.5)
      + (MIN(access_count, 10) * 0.1)          -- ACCESS_SCORE_CAP=10 ⇒ max +1.0 (Boids item 1)
      + (confidence_provenance * 2.0)         -- unassessed/NULL provenance ⇒ neutral 0.5
      + tier_boost
      + recency_decay
```

| Factor | Weight | Notes |
|--------|--------|-------|
| FTS relevance | -1.0x | SQLite FTS5 rank (negative = better match) |
| Priority | 0.5x | User-assigned 1-10 scale |
| Access count | 0.1x | How often recalled (capped at `ACCESS_SCORE_CAP` = 10 for scoring ⇒ max +1.0, Boids item 1) |
| Confidence | 2.0x | 0.0-1.0 certainty; **provenance-aware** — an unassessed row (caller omitted confidence, or a NULL provenance) scores neutral 0.5 |
| Tier boost | +3.0 / +1.0 / +0.0 | long / mid / short |
| Recency decay | `1/(1 + days*0.1)` | Recent memories rank higher |

**Optional `min_score` relevance cutoff (`v1.0.1`, [#10741](https://github.com/alphaonedev/ai-memory-mcp/issues/10741)):** MCP `memory_recall`, HTTP `GET`/`POST /api/v1/recall`, and CLI `ai-memory recall --min-score <f64>` accept an optional inclusive relevance floor (`score >= min_score`) applied after reranking and `#518` session recency boost across both SQLite and PostgreSQL 19.0. Validation is fail-closed: `min_score` must be a finite `f64 >= 0.0` (`NaN`, `±Inf`, negative values, and `-0.0` are rejected). Omitting `min_score` (`None`) preserves 100% backwards-compatible `v1.0.0` behavior.

> **Trust posture (GA disclosure, Boids items 1+2 / #3922, 5-agent vote `4d3ea1c5`).**
> At v1.0.0 (`645b67a631eb`), recall popularity is capped (+1.0 max),
> counts **distinct attributed readers** (`#3930` / `#10646` `G-06` — 1
> agent recalling 50× adds at most `+1`, anonymous reads add `0`, with a
> single-agent TTL floor cap), and no longer escalates priority or tier
> (autonomous priority up-arm removed, `G-11`); unassessed `'default'`
> rows and bare `MemoryKind::Claim` rows without corroboration are capped
> to `0.5` (`G-03a`, never `Confirmed`). For declaration-gaming controls,
> opt-in `[corroboration]` (`G-03b`) enforces multi-writer / distinct-model
> corroboration (`Asserted -> Corroborated -> Established`,
> `same_model_family_discount = 0.5`) and `cap_non_operator_writes = true`
> clamps non-operator writes (`confidence <= 0.75`, `priority <= 7`,
> `tier = "long" -> "mid"`). When `[corroboration]` is left at its default
> off posture, non-`Claim` priority/tier/explicit confidence remain
> caller-asserted.
> A quantified residual on the confidence term: the schema-v39 SQLite
> migration added `confidence_source` as `TEXT NOT NULL DEFAULT
> 'caller_provided'`, so **every row predating v39 was backfilled to
> `caller_provided` and keeps the full +2.0** — and those are the oldest,
> most-recalled rows. The same holds on Postgres, whose `memories`
> `confidence_source` is likewise `NOT NULL DEFAULT 'caller_provided'`
> (bootstrap + migrate_v38), so legacy rows there are also backfilled to
> `caller_provided`. Only a `'default'` provenance (caller omitted
> confidence) is neutralised; a legacy `caller_provided` row is
> indistinguishable from an explicit caller value and is not. (The CASE's
> `OR ... IS NULL` arm is defensive-dead on `memories`, NOT NULL on both
> backends.)

---

## Memory Tiers

| Tier | TTL | Use Case | Examples |
|------|-----|----------|----------|
| `short` | 6 hours (configurable) | Throwaway context | Current debugging state, temp variables, error traces |
| `mid` | 7 days (configurable) | Working knowledge | Sprint goals, recent decisions, current branch purpose |
| `long` | Permanent | Hard-won knowledge | Architecture, user preferences, corrections, conventions |

### Automatic Behaviors

Recall records the access in the append-only `recall_observations` ledger and returns without touching `memories`. The access bookkeeping below is applied by the periodic **fold job** (`db::fold_recall_accesses`, `AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS`, default 60 s, plus a fold at the top of every GC tick) — so on an MCP-stdio-only deployment with no `ai-memory serve` daemon it does not run until a gc chokepoint. The fold bumps `access_count` (capped at 1,000,000), `last_accessed_at` and the TTL floor only.

- **TTL extension on a recorded access**: short memories get +1 hour, mid memories get +1 day (floor-only — an access can extend a memory's life, never shorten it)
- **No access-driven promotion**: recall access extends TTL only; tier promotion and priority changes are explicit operations (`memory_promote`, `update`). v1.0.0 Boids item 1 (vote `4d3ea1c5`) removed the former mid→long auto-promotion and the priority ladder on both backends
- **Contradiction detection**: warns when a new memory conflicts with an existing one in the same namespace
- **Deduplication**: upsert on title+namespace; tier never downgrades on update

---

## Configurable TTL

Default TTLs (6 hours for short, 7 days for mid) can be overridden in `~/.config/ai-memory/config.toml` under the `[ttl]` section:

```toml
[ttl]
short_ttl_secs = 21600      # short-tier TTL in seconds (default: 21600 = 6 hours)
mid_ttl_secs = 604800        # mid-tier TTL in seconds (default: 604800 = 7 days)
long_ttl_secs = 0            # long-tier TTL in seconds (default: 0 = never expires)
short_extend_secs = 3600     # TTL extension on recall for short-tier memories in seconds (default: 3600 = +1h)
mid_extend_secs = 86400      # TTL extension on recall for mid-tier memories in seconds (default: 86400 = +1d)
```

All five fields are optional -- omit any to keep the default. Set any value to 0 to disable expiry for that tier. Values are clamped to a 10-year maximum; negative extension values are clamped to 0.

> **Note:** Configuration is loaded once at process startup. Changes to `config.toml` require restarting the ai-memory process (MCP server, HTTP daemon, or CLI) to take effect.

---

## Archive

When garbage collection expires a memory, it can be **archived** instead of permanently deleted. Archived memories are moved to a separate store and can be browsed, restored, or purged later.

### Configuration

Enable archiving in `~/.config/ai-memory/config.toml`:

```toml
archive_on_gc = true   # archive expired memories instead of deleting them (default: true)
```

### CLI Commands

The `archive` subcommand manages the archive:

```bash
ai-memory archive list                          # list archived memories
ai-memory archive list --namespace my-project   # filter by namespace
ai-memory archive restore <id>                  # restore an archived memory to active store
ai-memory archive purge --older-than-days 90     # permanently delete archives older than 90 days
ai-memory archive stats                         # show archive statistics
```

> **Note:** Restored memories get their `expires_at` cleared (become permanent until the next TTL assignment).

### MCP Tools

Four archive tools are available to MCP clients:

| Tool | Description |
|------|-------------|
| `memory_archive_list` | List archived memories (with optional namespace/tier/tag filters) |
| `memory_archive_restore` | Restore an archived memory back to the active store |
| `memory_archive_purge` | Permanently delete archived memories matching filters |
| `memory_archive_stats` | Get archive statistics (counts by tier, namespace, age) |

### HTTP Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/archive` | List archived memories (with optional filters) |
| POST | `/api/v1/archive/{id}/restore` | Restore an archived memory to the active store |
| DELETE | `/api/v1/archive` | Purge archived memories matching filters |
| GET | `/api/v1/archive/stats` | Archive statistics (counts by tier, namespace, age) |

---

## Security

ai-memory includes hardening across all input paths:

- **Transaction safety** -- all multi-step database operations use transactions; no partial writes on failure
- **FTS injection prevention** -- user input is sanitized before reaching FTS5 queries; special characters are escaped
- **Error sanitization** -- internal database paths and system details are stripped from error responses; clients see structured error types (NOT_FOUND, VALIDATION_FAILED, DATABASE_ERROR, CONFLICT)
- **Body size limits** -- HTTP request bodies are capped at **2 MiB** (`HTTP_BODY_LIMIT_BYTES` in `crates/ai-memory-http/src/router.rs`, re-exported in `src/lib.rs`) via Axum's `DefaultBodyLimit`, applied as a **root-level router layer** (the `.layer(DefaultBodyLimit::max(HTTP_BODY_LIMIT_BYTES))` on the root router in `crates/ai-memory-http/src/router.rs`) — so it covers every route, including `POST /api/v1/memories/bulk`, `POST /api/v1/import` and `POST /api/v1/sync/push`. Size your bulk ingest and federation batches against 2 MiB, not against a per-route exception; there is none. The MCP stdio line cap is separately 16 MiB (`-32700` on overrun)
- **Bulk operation limits** -- bulk create endpoints enforce maximum batch sizes to prevent resource exhaustion
- **CORS** -- deny by default: the router installs `CorsLayer::new()` (`crates/ai-memory-http/src/router.rs`), which allows no origin, so browsers receive no `Access-Control-Allow-Origin` header. A keyless daemon also refuses a non-loopback bind: `api_key_bind_guard` (`src/daemon_runtime.rs`) rejects startup without an `api_key` on any host other than loopback (#1458, #7247)
- **Input validation** -- every write path validates title length, content length, namespace format, source values, priority range (1-10), confidence range (0.0-1.0), tag format, tier values, relation types, and ID format
- **Link validation in sync** -- all links are validated (both IDs, relation type, no self-links) before import during sync operations
- **Thread-safe color** -- terminal color detection uses `AtomicBool` for safe concurrent access
- **Local-only HTTPS (zero-plaintext)** -- the daemon binds to `127.0.0.1` by default and serves HTTPS/TLS only (`#3705`/`#3709`); not exposed to the network unless configured with authentication and operator PKI
- **WAL mode** -- SQLite Write-Ahead Logging for safe concurrent reads during writes

---

## Documentation

| Guide | Audience |
|-------|----------|
| [The Big 5, North Star & Moonshot](https://alphaonedev.github.io/ai-memory-mcp/north-star-moonshot.html) | Foundational release standards ([checklist.agenticmem.co](https://checklist.agenticmem.co/)), 4 North Star pillars ([test.agenticmem.co/northstar](https://test.agenticmem.co/northstar)), and `M1`–`M7` selection criteria for enterprises & autonomous AI NHIs / AGI / ASI |
| [What's new in v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html) | **Flagship v1.0.0 GA visual walk-through** — secure-default flips, schema `v109`, Enterprise Federation PG 19.0 + AGE 1.7.0 + pgvector 1.0.0, A2A 1.0, Batman Mode |
| [Release notes v1.0.0](docs/v1.0.0/release-notes.md) | **v1.0.0 GA baseline release notes** — "defaults stop lying" secure-default flips, crypto-core stage, `asi-hard` posture, schema `v78→v109` ([`v1.0.0`](https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v1.0.0)) |
| [Complete `config.toml` Reference](https://alphaonedev.github.io/ai-memory-mcp/configuration.html) | Every configuration section (28), field (50), default, env override, and validation rule |
| [Singleton MCP SQLite Guide](https://alphaonedev.github.io/ai-memory-mcp/singleton-mcp-sqlite.html) | Zero-to-production local-first MCP setup, SQLCipher/sealing, `VACUUM INTO` backups, and `doctor` |
| [Enterprise Federation PG 19 Guide](https://alphaonedev.github.io/ai-memory-mcp/enterprise-federation-pg19.html) | Full-security `PG 19.0 + AGE 1.7.0 + pgvector 1.0.0`, 3-leg TLS, mTLS/pins, and 25/25 `doctor --posture enterprise-federation` |
| [Zero-Touch Crypto Key Lifecycle](https://alphaonedev.github.io/ai-memory-mcp/crypto-key-lifecycle.html) | Data-at-rest (`0x02`–`0x05`, escrow, recovery) & data-in-transit (3-leg TLS, mTLS, dual-allowlist rotation) |
| [Batman Mode Security & Operations](https://alphaonedev.github.io/ai-memory-mcp/batman-mode.html) | Forms 1–7, operator-signed governance rules `R001`–`R004`, enforcement boundaries, audit chain, and recovery |
| [Changelog](CHANGELOG.md) | Every release, newest first (`[1.0.5]` + `[1.0.4]` + `[1.0.3]` + `[1.0.2]` + `[1.0.1]` + `[1.0.0]` + `[Unreleased]` at the top) |
| [Release notes v0.9.0](docs/v0.9.0/release-notes.md) | Prior release (`security-hardening`) — store-path agent attestation, dual MCP+HTTP hook-enforcement gate, schema v78 |
| [Release notes v0.8.0](docs/v0.8.0/release-notes.md) | Prior release (`distributed-coordination`) — coordination substrate, typed cognition, federation hardening, enforcing governance, schema v58→v70 |
| [Coordination tool reference](docs/coordination.md) | The v0.8.0 action / lease / signal / checkpoint / routine primitives (`memory_action_*` / `_lease_*` / `_signal_*` / `_checkpoint_*` / `_routine_*`) |
| [Migration Guide v0.7](docs/MIGRATION_v0.7.md) | Upgrading from v0.6.x (covers attested-cortex, hooks, transcripts, AGE, permissions, G1 inheritance fix) |
| [What's new in v0.7](docs/whats-new-v07.html) | Visual walk-through of the `attested-cortex` substrates |
| [`attested-cortex` RFC](docs/v0.7/rfc-attested-cortex.md) | Design rationale for the four v0.7 architectural decisions |
| [v0.7 compatibility matrix](docs/v0.7/compatibility-matrix.html) | Per-feature default-vs-opt-in matrix |
| [Installation Guide](docs/INSTALL.md) | Getting it running (includes MCP setup for multiple AI platforms) |
| [User Guide](docs/USER_GUIDE.md) | AI assistant users who want persistent memory |
| [Developer Guide](docs/DEVELOPER_GUIDE.md) | Building on or contributing to ai-memory |
| [Admin Guide](docs/ADMIN_GUIDE.md) | Deploying, monitoring, and troubleshooting |
| [Engineering Standards](docs/ENGINEERING_STANDARDS.md) | Code, test, security, and release standards (authoritative) |
| [AI Developer Workflow](docs/AI_DEVELOPER_WORKFLOW.md) | Step-by-step workflow for AI coding agents contributing to this repo |
| [AI Developer Governance Standard](docs/AI_DEVELOPER_GOVERNANCE.md) | Policy for AI participation: authority, attribution, review, audit |
| [GitHub Pages](https://alphaonedev.github.io/ai-memory-mcp/) | Visual overview with animated diagrams |

---

## License

Copyright 2026 **AlphaOne LLC**.

Licensed under the [Apache License, Version 2.0](LICENSE) (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

> <http://www.apache.org/licenses/LICENSE-2.0>

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

### Legal Disclaimer, Assumption of Risk, Lawful Use & Indemnification (Apache-2.0 §§7–9)

To the maximum extent permitted by applicable law, in no event and under no legal theory (whether in tort including negligence, contract, strict liability, or otherwise) shall **AlphaOne LLC**, its affiliates, officers, contributors, or maintainers be responsible or liable for any direct, indirect, incidental, special, exemplary, punitive, or consequential damages — including without limitation **data loss, data corruption, data erasure, data destruction, system failure, business interruption, or security breach** — arising out of or relating to the use, inability to use, or reliance on `ai-memory`, automated AI agent actions, or documentation, even if advised of the possibility of such damages. By downloading, installing, deploying, or using `ai-memory`, you assume **sole and full responsibility** for testing, validating, securing, backing up, operating, and ensuring the strictly **lawful use** of every deployment in compliance with all applicable laws and regulations, and — to the fullest extent permitted by applicable law — you agree to **indemnify, defend, and hold harmless** AlphaOne LLC, its officers, affiliates, contributors, and maintainers from and against any claims, damages, liabilities, losses, and expenses arising out of your use, misuse, deployment, data loss or destruction, or violation of applicable law. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

For authenticated, metadata-only operator access, see the [health monitoring API](docs/HEALTH-MONITORING.md).

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).
