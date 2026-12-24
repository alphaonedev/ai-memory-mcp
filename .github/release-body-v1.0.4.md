# ai-memory `v1.0.4` (Patch 4)

Zero-migration drop-in hardening & 100-agent soak release on the `v1.0.0` GA schema `v109` baseline across all 14 workspace crates (`L0 -> L5`) and all 7 distribution channels.

## Highlights
- **Hardening Wave 1 (`#10416`, `#10417`, `#10418`, `#10430`, `#10753`, `#4871`):** Unified `WriteClock` timestamp routing across SQLite/PostgreSQL link & `gc_stats` paths and witness `head-anchor.log` hygiene.
- **Atomic SQLite Resolve & Bare-Supersedes Advisory Warning (`#10816`):** Atomic resolve path plus explicit advisory warning on bare `supersedes` links across MCP, HTTP, and CLI.
- **100-Agent Concurrent Soak Harness (`scripts/soak/run_100_agent_soak.py`):** Reproducible SQLite & PostgreSQL `19.0` 100-agent concurrent soak verification (RSS, FD, zero BUSY/errors, zero leaked children, zero tmpfs).
- **Release & Docs Discipline:** Per-crate `L0 -> L5` crates.io publish loop, repeatable `scripts/release/sync_release_docs.py`, and `#10521` PQC promoted to `CANNOT SLIP` for `v1.1.0`.

> **Certified Data-Tier Provenance (`#9927`):** PostgreSQL `19.0` + Apache AGE `1.7.0`, built from upstream PG19 branch commit `c6b043d` plus upstream fix commit `06ce678d` (`apache/age#2581`) (not a tagged Apache release; upstream has no `1.7.0` release for PostgreSQL 19) + `pgvector 1.0.0`.
