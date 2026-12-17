<div align="center">

# ai-memory v1.0.2 (Patch 2) — PG 19 & SQLite Concurrency, O(L²) Token DoS Fix & Bounded RSS

### Drop-in schema `v109` patch release for SQLite & PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7.

**Zero schema migrations (`schema v109`).** **PostgreSQL `UNNEST` batching, CTE `find_paths` & parallel hybrid recall.** **SQLite `wal_pool` concurrent read pool.** **Linear `count_tokens_cl100k_linear` O(L²) DoS fix.** **Bounded LRU trackers + `Arc<[f32]>` + `Arc<EffectivePolicy>`.**

[![crates.io](https://img.shields.io/crates/v/ai-memory?logo=rust&label=crates.io&color=e43717)](https://crates.io/crates/ai-memory)
[![PyPI](https://img.shields.io/pypi/v/ai-memory-mcp?logo=pypi&logoColor=white&label=PyPI&color=3776AB)](https://pypi.org/project/ai-memory-mcp/)
[![npm](https://img.shields.io/npm/v/%40alphaone%2Fai-memory?logo=npm&label=npm&color=cb3837)](https://www.npmjs.com/package/@alphaone/ai-memory)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Schema](https://img.shields.io/badge/schema-v109-6f42c1)
![Backends](https://img.shields.io/badge/backends-SQLite%20%7C%20PostgreSQL%2019%2BAGE%2Bpgvector-2ea44f)

**[📊 Benchmarks Suite](https://alphaonedev.github.io/ai-memory-mcp/benchmarks.html) · [⚡ Performance Tuning](https://alphaonedev.github.io/ai-memory-mcp/performance-tuning.html) · [🏛️ Enterprise PG 19 Guide](https://alphaonedev.github.io/ai-memory-mcp/enterprise-federation-pg19.html) · [📜 Full Changelog](https://github.com/alphaonedev/ai-memory-mcp/blob/main/CHANGELOG.md)**

</div>

---

## Upgrade Safety & Compatibility

- **Zero schema migrations:** `v1.0.2` remains on `schema v109` across both SQLite and PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7.
- **Verified drop-in upgrade and direct binary rollback:** Direct drop-in replacement for `v1.0.0` GA and `v1.0.1` Patch 1 databases with zero breaking API, CLI, MCP, or `config.toml` changes.
- **All `v1.0.0` / `v1.0.1` secure defaults remain active:** Includes all `32/32` `asi-hard` knobs (`AI_MEMORY_MTLS_AGENT_BINDING=enforce`) and `25/25` Enterprise Federation posture checks.

---

## What Changed in `v1.0.2` (Patch 2)

### 1. Phase 1 P0 Performance & Concurrency (`#10749`, PR `#10760`)
- **PostgreSQL 19.0 hot paths:** Upgraded `store_batch` to `UNNEST` array batching, `find_paths` to recursive CTE graph traversal, hybrid recall to parallel `FTS || ANN` execution, and `get_batch` to batched lookups.
- **SQLite WAL read pool (`wal_pool`) & cancel-safe blocking bridges (`#4090`, `#10749`, PR `#10760`):** Concurrent SQLite readers scale across a dedicated read-only WAL connection pool without serializing behind the writer lock, backed by centralized `spawn_blocking_with_tracing`.
- **O(L²) `tiktoken` DoS fix:** Replaced unbounded full-buffer tokenization on long unbroken payloads with linear chunking (`count_tokens_cl100k_linear`).
- **Flat sustained RSS:** Bounded in-memory tracker caches with LRU eviction, shared embeddings via `Arc<[f32]>`, and shared governance policies via `Arc<EffectivePolicy>`.

### 2. Engineering Velocity, CI Hardening & SDK Hygiene (PR `#10750`, PR `#10751`, PR `#10754`, PR `#10758`)
- **Wave-1 test & CI consolidation (`#10758`):** Consolidated `1,279` integration test binaries into `17` domain harnesses (`22` total integration test binaries), added `PgTestPool` parallel slot isolation, sharded `llvm-cov` coverage sweeps with TLS PG startup retry hardening, enabled `ci-release` thin-LTO + `mold` (`#10754`), and added the `#7263` module-layering lint ratchet (`#10755`).
- **Hardened docs-only PR short-circuit & offline `build_index.py` (`#10751`):** Verified static docs-only PRs on protected branches short-circuit heavy Rust/coverage jobs while keeping `push`/`merge_group`, non-PR events, `docs/certification/**`, `docs/ops/**`, case-folded paths, and all code/script edits fail-closed.
- **Python SDK cycle break (`#10750`):** Extracted shared leaf types into `sdk/python/ai_memory/_types.py` to break the 7-file import cycle.

---

## Install / Upgrade

- **Homebrew (macOS / Linux):** `brew upgrade alphaonedev/tap/ai-memory`
- **Cargo (crates.io):** `cargo install ai-memory --version 1.0.2 --locked`
- **Container (GHCR):** `docker pull ghcr.io/alphaonedev/ai-memory:1.0.2`
- **Python SDK (PyPI):** `pip install --upgrade "ai-memory-mcp==1.0.2"`
- **TypeScript SDK (npm):** `npm install @alphaone/ai-memory@1.0.2`
- **Pre-built binaries:** Verified SHA-256 checksums, CycloneDX SBOMs, and Sigstore OIDC build provenance are attached to this GitHub Release.
