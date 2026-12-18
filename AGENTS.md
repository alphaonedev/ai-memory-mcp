# AGENTS.md

Cross-agent entry point for autonomous AI agents (Antigravity, Codex CLI, Claude Code, Cursor, Gemini CLI, OpenCode, and MCP clients) installing, operating, or contributing to `ai-memory` (`v1.0.2`, schema `v109`, Apache-2.0).

## 1. Installing & Operating `ai-memory` (For Autonomous Agents)

Read the machine-readable playbooks first:

- Quick index: [`llms.txt`](llms.txt) ([hosted](https://alphaonedev.github.io/ai-memory-mcp/llms.txt))
- Complete single-fetch playbook: [`docs/llms-full.txt`](docs/llms-full.txt) ([hosted](https://alphaonedev.github.io/ai-memory-mcp/llms-full.txt))
- Agent-first setup guide: [`docs/guides/agent-first-setup.md`](docs/guides/agent-first-setup.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/agent-first-setup.html))
- AI Agent user guide: [`docs/guides/ai-agent-user-guide.md`](docs/guides/ai-agent-user-guide.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/ai-agent-user-guide.html))
- Full-spectrum Docker guide: [`docs/guides/docker-deployment.md`](docs/guides/docker-deployment.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/docker-deployment.html))
- MCP registry & directory manifests: [`server.json`](server.json), [`glama.json`](glama.json)

Choose your topology:

- **Track 1 — Singleton MCP (SQLite, single agent/node):** Run `ai-memory mcp --tier autonomous --profile core` (`8` advertised tools: `7` core tools + `memory_capabilities` schema discovery) or `--profile full` (`106` tools) with optional Batman-Active Mode (Forms 1–7).
- **Track 2 — Enterprise Federation Full Profile + Full Security (`asi-hard`) + Batman-Active Mode (clusters, swarms, hives):** Pair native PostgreSQL 19.0 + Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19) + pgvector 0.8.7 (`sslmode=verify-full`, `SCRAM-SHA-256-PLUS`, `AI_MEMORY_SECURITY_PROFILE=asi-hard` (`32/32` pinned knobs), `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1`, mTLS + Ed25519 PoP attestation, Google A2A 1.0). Confirm `ai-memory doctor --posture enterprise-federation --json` exits `0` (`25/25 PASS`).

### Runtime Discipline

- **Progressive disclosure & compact recall:** Prefer `format="toon_compact"` (compact pipe-delimited summary table omitting full bodies, confidence, and timestamps) with an explicit `budget_tokens` cap and optional `min_score` relevance floor (`#10741`: finite `f64 >= 0.0`, inclusive `score >= min_score`; rejects `NaN`, `±Inf`, negative values, and `-0.0`; omitted by default) on `memory_recall`, HTTP `GET`/`POST /api/v1/recall`, or CLI `ai-memory recall --min-score <f64>`, then call `memory_get` only for the specific IDs you need.
- **Reflection, calibration & skill registry:** Use `memory_atomise` (local SQLite), `memory_reflect` (bounded by `max_reflection_depth`), `memory_calibrate_confidence`, and `memory_skill_promote_from_reflection` / `memory_skill_compositional_context` for versioned, SHA-256-verified skills.
- **Fail-closed semantics:** Never bypass `401`, `403 ATTESTATION_FAILED`, `409 SEALED_EXPORT_REFUSED`, `429 SWARM_GUARD_TRIPPED`, `501` (SQLite-only HTTP routes on PG), `503 RECORD_STOPPED`, or Form 7 `decision: "refuse"`.

## 2. Contributing to This Repository

Before modifying code, read [`CLAUDE.md`](CLAUDE.md), [`docs/AI_DEVELOPER_WORKFLOW.md`](docs/AI_DEVELOPER_WORKFLOW.md), [`docs/AI_DEVELOPER_GOVERNANCE.md`](docs/AI_DEVELOPER_GOVERNANCE.md), [`docs/ENGINEERING_STANDARDS.md`](docs/ENGINEERING_STANDARDS.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md).

### Mandatory Verification Gates

- **CodeGraph first:** Query the CodeGraph index before `grep`/`find` for structural questions (`src/` symbols, call sites, blast radius).
- **Formatting & lint:** `cargo fmt --all --check` and `cargo clippy --all-targets -- -D warnings -D clippy::all -D clippy::pedantic` (across default, `--features sal`, `--features sal-postgres`, `--features vectorlite`).
- **Tests & parity:** Write red-first regression tests named with the issue number on both SQLite and PostgreSQL when a surface exists on both backends; run targeted `cargo test --test <name>` binaries (never skip `tests/qual_*` ceiling pins).
- **Zero `/tmp` / `tmpfs`:** Never write temporary files, sockets, logs, or test fixtures under `/tmp`, `/var/tmp`, `/private/tmp`, `/dev/shm`, or `/run`; use disk-backed scratch directories.
- **Staging & signatures:** Never run `git add -A` after check scripts (stage explicit paths only). Sign every commit (`git commit -S`, verified `%G? == G`) and end every commit message with a `Co-Authored-By:` trailer.
- **Claims discipline:** Follow [`docs/v1.0.0/perfect-endpoint-assessment/waves/w7-a3-claims-discipline.md`](docs/v1.0.0/perfect-endpoint-assessment/waves/w7-a3-claims-discipline.md) — never publish unpinned benchmark numbers or prohibited RSI/containment claims (`CLAIMED != ATTESTED`).
- **Releases:** Never cut tags or dispatch `.github/workflows/release.yml` without explicit operator authorization; documentation-only merges to `main` never trigger a release.
