<div align="center">

# ai-memory v1.0.3 (Patch 3) — 14-Crate Workspace Architecture, Rust 1.100.1, pgvector 1.0.0 & Zero-Cycle Module DAG

### Drop-in schema `v109` patch release for SQLite & PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0.

**Zero schema migrations (`schema v109`).** **14-crate publishable Rust workspace (`ai-memory` + 13 cohesive layered crates, `L0 → L5` DAG with `0` upward edges).** **Certified `Rust 1.100.1` + `pgvector 1.0.0`.** **`180 / 180` per-module coverage >= 90% (zero lowered thresholds).** **18 A2A hygiene & protocol fixes + Stage-B crates.io workspace publish.**

[![crates.io](https://img.shields.io/crates/v/ai-memory?logo=rust&label=crates.io&color=e43717)](https://crates.io/crates/ai-memory)
[![PyPI](https://img.shields.io/pypi/v/ai-memory-mcp?logo=pypi&logoColor=white&label=PyPI&color=3776AB)](https://pypi.org/project/ai-memory-mcp/)
[![npm](https://img.shields.io/npm/v/%40alphaone%2Fai-memory?logo=npm&label=npm&color=cb3837)](https://www.npmjs.com/package/@alphaone/ai-memory)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Schema](https://img.shields.io/badge/schema-v109-6f42c1)
![Backends](https://img.shields.io/badge/backends-SQLite%20%7C%20PostgreSQL%2019%2BAGE%2Bpgvector%201.0-2ea44f)

**[📊 Benchmarks Suite](https://alphaonedev.github.io/ai-memory-mcp/benchmarks.html) · [⚡ Performance Tuning](https://alphaonedev.github.io/ai-memory-mcp/performance-tuning.html) · [🏛️ Enterprise PG 19 Guide](https://alphaonedev.github.io/ai-memory-mcp/enterprise-federation-pg19.html) · [📜 Full Changelog](https://github.com/alphaonedev/ai-memory-mcp/blob/main/CHANGELOG.md)**

</div>

---

## Upgrade Safety & Compatibility

- **Zero schema migrations:** `v1.0.3` remains on `schema v109` across both SQLite and PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0.
- **Verified drop-in upgrade and direct binary rollback:** Direct drop-in replacement for `v1.0.0` GA, `v1.0.1` Patch 1, and `v1.0.2` Patch 2 databases with zero breaking API, CLI, MCP, or `config.toml` changes.
- **All `v1.0.0` / `v1.0.1` / `v1.0.2` secure defaults remain active:** Includes all `32/32` `asi-hard` knobs (`AI_MEMORY_MTLS_AGENT_BINDING=enforce`) and `25/25` Enterprise Federation posture checks.

---

## What Changed in `v1.0.3` (Patch 3)

### 1. 14-Crate Layered Workspace Architecture & Zero-Cycle Module DAG (`#10749`, PR `#10769`, `#10776`, `#10779`–`#10782`, `#10818`)
- **Full Phase 3A–3C workspace decomposition:** Split the single-crate monolith into **14 cohesive crates** (`ai-memory` + 13 layered crates: `ai-memory-a2a`, `ai-memory-mcp-core`, `ai-memory-ffi`, `ai-memory-test-support`, `ai-memory-security`, `ai-memory-ml`, `ai-memory-sal`, `ai-memory-store-sqlite`, `ai-memory-store-postgres`, `ai-memory-federation`, `ai-memory-engine`, `ai-memory-mcp`, `ai-memory-http`) with an acyclic 6-layer (`L0 → L5`) module DAG (`layering_lint` burned down from `629 → 0` upward edges).
- **Stage-B crates.io workspace publishing:** All 14 workspace crates carry self-contained compile-time migration SQL (`CARGO_MANIFEST_DIR`) and pinned versioned internal dependencies so `cargo install ai-memory --version 1.0.3 --locked` builds cleanly from crates.io.
- **Zero-compromise coverage & CI speed:** Enforced **`180 / 180` per-module line coverage >= 90%** across all 14 workspace crates (`0` thresholds lowered), scoped `PgTestPool` strictly to PostgreSQL harnesses (eliminating `4,500+` redundant SQLite resets and cutting macOS SQLite CI to ~17 min), and hardened atomic `#3491` `vector(384)` slot-reset healing.

### 2. Certified Toolchain & Enterprise Data Tier Upgrade (PR `#10764`, PR `#10768`)
- **Rust `1.100.1` standardization (`#10757`, PR `#10764`):** Standardized `rust-toolchain.toml`, Dockerfiles, packaging, and all CI/release workflows on Rust `1.100.1` (while preserving MSRV `1.98` compatibility), deduplicated release CI triggers (`#10762`), and resolved all 40 Rust `1.100.1` `clippy::pedantic` test lints.
- **PostgreSQL `19.0` + Apache AGE `1.7.0` + `pgvector 1.0.0` (PR `#10768`):** Upgraded the certified Enterprise Federation data tier to `pgvector 1.0.0` across CI, Dockerfiles, and certification pins.
- **3-Continent Fleet Control Reliability (PR `#10821`):** Hardened `broadcast_control_body` (`SignedFleetRecordStop` and `SignedRewindIntent`) to drain slower peers via a detached background task after quorum `W` is met, verified live `9/9` across `nyc1`, `ams3`, and `sgp1`.

### 3. A2A Protocol Hygiene, Recall Feedback & Documentation (PR `#10818`, `#10810`, `#10811`, `#10814`, `#10820`)
- **18 A2A & hygiene fixes landed (`#10759`, `#10785`–`#10793`, `#10797`–`#10800`, `#10805`, `#8681`, `#8682`, `#9457`):** Closed 18 protocol, routing, security, and hygiene findings ahead of the `v1.1.0` native A2A push plane.
- **Published architecture & continuity blueprints:** Shipped the `v1.1.0` 16-day roadmap (`docs/ROADMAP-v1.1.0-16DAY.md`), native Google/LF A2A v1.0 architecture diagrams, JEPA/ASI moonshot blueprint (`#10765`), and the Epoch-Based Unbounded Continuity Architecture (`#10819`, PR `#10820`).

---

## Install / Upgrade

- **Homebrew (macOS / Linux):** `brew upgrade alphaonedev/tap/ai-memory`
- **Cargo (crates.io):** `cargo install ai-memory --version 1.0.3 --locked`
- **Container (GHCR):** `docker pull ghcr.io/alphaonedev/ai-memory:1.0.3`
- **Python SDK (PyPI):** `pip install --upgrade "ai-memory-mcp==1.0.3"`
- **TypeScript SDK (npm):** `npm install @alphaone/ai-memory@1.0.3`
- **Pre-built binaries:** Verified SHA-256 checksums, CycloneDX SBOMs, and Sigstore OIDC build provenance are attached to this GitHub Release.
