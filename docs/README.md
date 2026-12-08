---
layout: doc
---
# ai-memory Documentation

<div align="center">

## 🎯 Current release · **v1.0.0** (`defaults stop lying`; `Cargo.toml` version stamp — the tag is not cut yet, so the newest PUBLISHED tag is **v0.10.0** `warn-carrier`) · ≥92% line coverage (ratchet pinned in [`.coverage-baseline`](../.coverage-baseline))

[![Release](https://img.shields.io/badge/release-v0.10.0-brightgreen?logo=github)](https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v0.10.0)
[![crates.io](https://img.shields.io/crates/v/ai-memory)](https://crates.io/crates/ai-memory)

**v1.0.0** consolidates the attested-cortex, Enterprise Federation (PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7), Batman-Active Mode (Forms 1–7), and Boid Poisoning (`#10646`, 17/17 controls) architecture at schema `v109`. Full release notes: [`v1.0.0/release-notes.md`](v1.0.0/release-notes.html) (prior milestone: [`v0.7.0/release-notes.md`](v0.7.0/release-notes.html)).

> **Postgres is not a parity backend.** At v1.0.0 the PostgreSQL + Apache AGE
> backend supports at least one method on **84 of the 97** unique production
> HTTP paths (`97` of `111` route registrations); the other **13 return a uniform `501 NOT IMPLEMENTED`** (fail-closed by design — never a
> silent read/write against the wrong database), and the **stdio MCP path is
> SQLite-only** (`ai-memory mcp` always opens a local rusqlite connection).
> Read [Backend parity](../README.md#backend-parity) before choosing Postgres.

**📦 [Latest published release — v0.10.0](https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v0.10.0)** ·
**🧪 [Evidence Hub (campaigns)](evidence/)** ·
**📊 [Frozen Claims](evidence.html)**

> The v0.6.x-era A2A-gate / Ship-gate GitHub Pages sites (`ai-memory-ai2ai-gate`,
> `ai-memory-ship-gate`) are retired as of the v1.0.0 docs consolidation
> (#2034) — their evidence is indexed on the [Evidence Hub](evidence/) above.

</div>

---

Navigation hub for the `docs/` directory. Every doc below is
authoritative for its topic; this page is just the map.

## Start here

- **[The Big 5, North Star & Moonshot](https://alphaonedev.github.io/ai-memory-mcp/north-star-moonshot.html)** — v1.0.0 GA release standards ([checklist.agenticmem.co](https://checklist.agenticmem.co/)), 4 North Star pillars ([test.agenticmem.co/northstar](https://test.agenticmem.co/northstar)), [`moonshot-synthesis.md`](strategy/moonshot-synthesis.html), and why enterprises & autonomous AI NHIs / AGI / ASI choose `ai-memory` (especially Enterprise Federation Full-Security PG `19.0` + Apache AGE `1.7.0` + pgvector `0.8.7`, Apache License 2.0).
- **[What's New in v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html)** — flagship v1.0.0 GA walk-through (Open Source · Apache License 2.0; schema `v109`, `106` MCP tools, `111` HTTP routes / `97` paths, `99`/`101` CLI subcommands, `31` `asi-hard` knobs, `25` enterprise-federation checks, **Phase 1 live testing 100% PASS (`#10681`, `#10684` at `9f6e509929e2`)**, **5/5 GA Standards PASS**, **AI NHI Existence-Bet Certification (`CERTIFIED YES`)**, and **Boid Poisoning `#10646` 100% COMPLETED (17/17)**).
- **[Phase 1, 2 & 3 Test Results, AI NHI Certification & Peer-Review Kit](https://alphaonedev.github.io/ai-memory-mcp/testing/)** — full Phase 1 Stage 1 (`#10681`: `106/106` MCP tools + `18/18` features PASS on `Linux x86_64` & `macOS arm64`), Stage 2+3 (`#10684`: `25/25` posture, `69/69` PG 19 + AGE 1.7.0 + pgvector 0.8.7 Enterprise Federation + `12/12` Batman-Active Forms 1–7 / mTLS `sync-daemon` / signed backup PASS, **5/5 GA Standards PASS**, **AI NHI Existence-Bet Certification CERTIFIED YES**), and **Phase 2 & Phase 3 DigitalOcean 3-Continent Cloud V&V (`#10687` CLOSED: `68/68` PASS, `7,855/7,855` Atlas corpus, `1,000`-NHI Hive, 9/9 zero-touch CA rotation, 10m+3m soak `0` errors — reproducible for peer review in [`deploy/do-v100/`](../deploy/do-v100/) & [`docs/v1.0.0/phase2-phase3-do-cloud-peer-review.md`](v1.0.0/phase2-phase3-do-cloud-peer-review.html))**.
- **[Complete `config.toml` Reference](https://alphaonedev.github.io/ai-memory-mcp/configuration.html)** — all 31 sections, 194 accepted config leaf keys (including `[swarm_guard]`, `[corroboration]`, `[decision]`), defaults, env overrides, and `ai-memory config` commands.
- **[Singleton MCP SQLite Guide](https://alphaonedev.github.io/ai-memory-mcp/singleton-mcp-sqlite.html)** — zero-to-production local-first MCP setup, SQLCipher/at-rest sealing, backups, and `doctor`.
- **[Enterprise Federation PG 19 Guide](https://alphaonedev.github.io/ai-memory-mcp/enterprise-federation-pg19.html)** — full-security PostgreSQL `19.0` + Apache AGE `1.7.0` + pgvector `0.8.7`, 3-leg TLS, mTLS/pins, `25/25` `doctor --posture enterprise-federation`, and `#10698` §7 certification **`STATUS=LIVE as of 2026-12-08`** (`246fec10efa9`, [`docs/compliance/evidence/cert-246fec10e/`](compliance/evidence/cert-246fec10e/)).
- **[Post-Epic `SWARM-BENCH` 500 & 1,000-Agent Proof](bench/swarm-bench-500-v1.0.0.md)** — `18/18` measured cells PASS across SQLite, 2-node HTTP federation, and live TLS PostgreSQL `19.0` at `645b67a631eb` (`0` post-rewind contaminated recall hits).
- **[Crypto Key Lifecycle](https://alphaonedev.github.io/ai-memory-mcp/crypto-key-lifecycle.html)** & **[Batman Mode](https://alphaonedev.github.io/ai-memory-mcp/batman-mode.html)** — zero-touch at-rest/in-transit key management and Forms 1–7 active defense.
- **[Integrate any agent with A2A](a2a-integration.html)** — enrolment, wake-driven
  loops, SDK receivers, federation and production troubleshooting.

- **[QUICKSTART.md](QUICKSTART.html)** — first memory stored + recalled
  in under 5 minutes (CLI, MCP, HTTP paths).
- **[GLOSSARY.md](GLOSSARY.html)** — every concept (agent, tier, scope,
  curator, quorum, SAL, …) with one-paragraph definitions and links.

## For end users

- **[USER_GUIDE.md](USER_GUIDE.html)** — MCP tool reference (every
  `memory_*` tool), agent identity, worked examples.
- **[CLI_REFERENCE.md](CLI_REFERENCE.html)** — every subcommand, flag,
  env var. Synced to the clap defs in `src/daemon_runtime.rs` (+ `src/cli/`).
- **[API_REFERENCE.md](API_REFERENCE.html)** — every HTTP endpoint,
  payload, status code, `curl` example.
- **[INSTALL.md](INSTALL.html)** — install recipes per platform +
  every major MCP-capable IDE.
- **[TROUBLESHOOTING.md](TROUBLESHOOTING.html)** — common errors, root
  causes, fixes.

## For admins

- **[ADMIN_GUIDE.md](ADMIN_GUIDE.html)** — deployment, feature tiers,
  clustering, webhooks, governance, schema migration.
- **[SECURITY.md](SECURITY.html)** — threat model, API key, mTLS,
  SQLCipher at rest, attested identity, SSRF hardening.
- **[ARCHITECTURAL_LIMITS.md](ARCHITECTURAL_LIMITS.html)** — performance
  bounds and constraints under the current design.
- **[anti-drift.md](anti-drift.html)** — swarm line-file capture
  (`ai-memory watch --host file:<path>`): path safety, per-file dedup,
  untrusted `observed_actor`, `SWARM_LINE_TAGS`. [#3587](https://github.com/alphaonedev/ai-memory-mcp/issues/3587) U2.
- **[ops/watch-wiring.md](ops/watch-wiring.html)** — U6 PREP systemd
  user unit + launchd agent templates for `watch --daemon` on inbox and
  outbox line files. Placeholders only; activation stays with the
  Conductor. [#3587](https://github.com/alphaonedev/ai-memory-mcp/issues/3587).
- **[wake-hub.md](wake-hub.html)** — the agent wake plane: the
  `agent_notified` bus, the `ai-memory wake-hub` switch, the bus sink
  between them, and the `ai-memory wake-listen` / `inbox --wait` client.
  States the NORMATIVE backstop inbox poll, what a wake may and may not
  carry, which topics a session may subscribe to and how it knows the
  subscription is live, the operator ceremony and the allowlist
  refresher, and why every bound there drops a hint rather than
  producing a wrong one. The plane is transport-only and content-free,
  and is explicitly NOT COVERED by the
  [enterprise-federation certification](compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md)
  (§6): losing the hub degrades wake latency, never a row. The rules the
  cert-expiry gate applies to that certification's amendment ledger are in
  [CERT-AMENDMENT-LEDGER-RULES.md](compliance/CERT-AMENDMENT-LEDGER-RULES.md).
- **[RUNBOOK-ollama-kv-tuning.md](RUNBOOK-ollama-kv-tuning.html)** —
  `OLLAMA_KV_CACHE_TYPE=q4_0` for 2–4× LLM memory reduction. Zero
  ai-memory code change.
- **[RUNBOOK-chaos-campaign.md](RUNBOOK-chaos-campaign.html)** —
  200-cycle-per-fault-class federation chaos procedure (requires
  real 3-host infra).
- **[RUNBOOK-curator-soak.md](RUNBOOK-curator-soak.html)** — 168-hour
  curator soak procedure against a production corpus. Defines
  reversal rate `R` as the honest autonomy metric.
- **[RUNBOOK-adapter-selection.md](RUNBOOK-adapter-selection.html)** —
  design history for the `serve --store-url postgres://…` adapter
  selection (originally scoped to v0.7.1; **shipped in v0.7.0**).

## For developers

- **[DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.html)** — architecture, module
  roles, recall pipeline, data model, environment variables.
- **[ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.html)** — code,
  test, security, and release standards. The four gates every PR
  must pass.
- **[AI_DEVELOPER_WORKFLOW.md](AI_DEVELOPER_WORKFLOW.html)** — the
  eight-phase workflow AI agents must follow (recall → plan →
  branch → implement → gates → self-review → PR → handoff).
- **[AI_DEVELOPER_GOVERNANCE.md](AI_DEVELOPER_GOVERNANCE.html)** —
  authority classes, attribution rules, memory governance, hard
  prohibitions.
- **[CONTRIBUTING.md](../CONTRIBUTING.md)** (repo root) —
  contributor procedures, CLA.

## Design decisions

- **[ADR-0001-quorum-replication.md](ADR-0001-quorum-replication.html)** —
  W-of-N quorum write model + chaos-testing methodology.
- **[ADR-0002-kg-schema-v15-backward-incompat.md](ADR-0002-kg-schema-v15-backward-incompat.html)** —
  KG schema v15 wire-level backward incompatibility.
- **[ADR-0003-kg-invalidation-eventual-consistency.md](ADR-0003-kg-invalidation-eventual-consistency.html)** —
  why KG link invalidation replicates eventually (not quorum-broadcast).

## SDKs

- **[sdk/typescript/README.md](../sdk/typescript/README.md)** —
  `@alphaone/ai-memory` sync client, all 27 methods + webhook verifier.
- **[sdk/python/README.md](../sdk/python/README.md)** — `ai-memory`
  package, sync + async clients, Pydantic v2 models.

## Release notes

- **[v1.0.0/release-notes.md](v1.0.0/release-notes.html)** — flagship v1.0.0 GA release notes, breaking secure defaults, and certification evidence.
- **[v1.0.0/phase2-phase3-do-cloud-peer-review.md](v1.0.0/phase2-phase3-do-cloud-peer-review.html)** — reproducible 3-continent DigitalOcean Phase 2 & Phase 3 peer-review guide.
- **[CHANGELOG.md](../CHANGELOG.md)** — Keep-a-Changelog formatted
  release history with mandatory disclosures for every GA.

## Getting help

1. Check the [Troubleshooting guide](TROUBLESHOOTING.html) first.
2. Search existing issues on GitHub.
3. Open a new issue at
   <https://github.com/alphaonedev/ai-memory-mcp/issues> with:
   - `ai-memory --version`
   - Your tier (`ai-memory stats --json`)
   - The last 50 lines of the daemon log (`journalctl -u ai-memory`)
4. For security vulnerabilities: **security@alpha-one.mobi**. Do not
   open public issues for those.

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).
