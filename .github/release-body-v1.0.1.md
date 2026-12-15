<div align="center">

# ai-memory v1.0.1 (Patch 1) — Security Hardening, PG 19 Recall Speed & `min_score` Precision

### Drop-in schema `v109` patch release for SQLite & PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7.

**Zero schema migrations (`schema v109`).** **13 P0 security & integrity fixes.** **`32/32` `asi-hard` knobs (`AI_MEMORY_MTLS_AGENT_BINDING=enforce`).** **PG 19.0 10K recall `3.84 ms` P95 macOS / `17.27 ms` P95 (`11.67 ms` P50) Linux (`100% R@5`).** **Backwards-compatible `min_score` recall precision cutoff.**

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

- **Zero schema migrations:** `v1.0.1` remains on `schema v109` across both SQLite and PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7.
- **Verified drop-in upgrade and direct binary rollback:** Verified on live `v1.0.0` GA databases across SQLite (`PRAGMA integrity_check=ok`, `verify-audit-trail` intact, hot `backup`/`restore` verified) and PostgreSQL 19.0 HTTPS (`verify-audit-trail` intact, `signed_events_dlq=0`).
- **All `v1.0.0` secure defaults remain active:** If upgrading from `v0.10.x` or earlier, review the `v1.0.0` secure-default flips in [`.github/release-body-v1.0.0.md`](https://github.com/alphaonedev/ai-memory-mcp/blob/main/.github/release-body-v1.0.0.md) first.

---

## What Changed in `v1.0.1` (Patch 1)

### 1. Security & Data Integrity (`#10719`, PR `#10734`)
- **13 P0 security and data-integrity fixes (`patch-1-p0`):** Closed all 13 Patch-1 P0 defects across attestation, federation, governance, and storage consistency.
- **`32/32` pinned `asi-hard` security posture:** Pinned `AI_MEMORY_MTLS_AGENT_BINDING=enforce` as the 32nd `asi-hard` knob so hardened deployments cryptographically bind mTLS client certificates to enrolled agent identities.

### 2. Performance & Reproducible Benchmarks (`#10728`, PR `#10736`, PR `#10743`, PR `#10744`, PR `#10745`)
- **PostgreSQL 19.0 10K recall tuning:** Switched disjunctive OR FTS fallback stages to `ts_rank`, delivering **`3.84 ms` P95 on macOS Apple Silicon** and **`17.27 ms` P95 (`11.67 ms` P50) on Linux** at 10K memories with **`100% R@5`**.
- **Apache AGE `kg_query`, `consolidate`, and SQLite warmup:** Batched PostgreSQL `consolidate` source fetches, optimized AGE graph traversals, and reduced SQLite cold-start warmup overhead.
- **Peer-reviewable benchmark suite & parity docs:** Added the zero-`/tmp` Python 3.12+ benchmark harness under `benchmarks/v1.0.0-ga/` (Tier-1, Tier-2, DolphinBench `DRIVER_CONTRACT.md` adapter, closed-loop triage/reporting) and full Linux + Apple Silicon parity documentation.

### 3. Recall Precision Cutoff (`min_score`, `#10741`)
- Added optional, backwards-compatible `min_score` precision filtering to MCP (`memory_recall`), HTTP (`GET` and `POST /api/v1/recall`), and CLI (`ai-memory recall --min-score <f64>`) across both SQLite and PostgreSQL 19.0.

### 4. Packaging, Ecosystem & CI Hygiene (`#10722`, `#10738`, `#10739`, `#10742`, `#2635`)
- Cleaned up Android packaging to 64-bit ABIs only (`#10722`).
- Added `glama.json` MCP metadata, root `AGENTS.md`, and Ask DeepWiki auto-refresh badge (`#10738`, `#10739`).
- Removed stale repository dot-artifacts (`#10742`) and resolved the `#2635` shell paste-hazard gate regression (`test_docs_shell_paste_safe_8311.py` 24/24 PASS).

---

## Install / Upgrade

- **Homebrew (macOS / Linux):** `brew upgrade alphaonedev/tap/ai-memory`
- **Cargo (crates.io):** `cargo install ai-memory --version 1.0.1 --locked`
- **Container (GHCR):** `docker pull ghcr.io/alphaonedev/ai-memory:1.0.1`
- **Python SDK (PyPI):** `pip install --upgrade "ai-memory-mcp==1.0.1"`
- **TypeScript SDK (npm):** `npm install @alphaone/ai-memory@1.0.1`
- **Pre-built binaries:** Verified SHA-256 checksums, CycloneDX SBOMs, and Sigstore OIDC build provenance are attached to this GitHub Release.
