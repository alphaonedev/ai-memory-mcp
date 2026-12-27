# ai-memory `v1.0.5` (Patch 5)

Zero-migration drop-in security, architecture, PQC-readiness, and Enterprise Federation hardening release on the `v1.0.0` GA schema `v109` baseline across all 14 workspace crates (`L0 -> L5`) and all 7 distribution channels (`#10830`).

## Highlights
- **Wave 1 P0 Blockers (`#10832`):** Resolved all 22 P0 critical blockers + `STD1-P1-5` across cryptographic chains (`SignableWrite` v2 + `AI_MEMORY_REQUIRE_WRITE_V2`, single-pass v2 audit verification), federation hardening, PostgreSQL ACID/DR, SQLite DR/WAL, ML/HNSW/decay, and corroboration/CTE security.
- **Wave 2 P1 Audit & 5-Standards Rollup (`#10849`):** Landed all 56 P1 audit and 5-standards items including lock-free `record_stop_read_freeze_layer` middleware, PG startup/rollback/drainer/witness parity, atomic action-DAG & checkpoint commutativity, durable `peer_reputation.json`, verified `lineage_records[]`, and atomic in-tx `signed_events` with multi-epoch `key_id` rotation.
- **Wave 3 Architecture, PQC Prep, Security, Ops/Perf/DR & Config Accuracy (`#10852`, `#10521`, `#10836`):**
  - `ARCH-01..13`: L0–L5 crate purity (`0` upward edges), PG SAL maintenance loops, `MemoryStoreOffload` + 5 HTTP coordination routes (`116` HTTP routes / `102` paths, `94/102` PG-supported), `ai-memory-http` decoupled from `ai-memory-mcp`, `ai-memory-http/src/router.rs`, `cli_queries.rs`, and crate-local migration SQL byte-identity verification.
  - `PQC-P1-1..4` (`#10521`): `suite_id` + canonical base64url CHECK constraints, `SuiteVerifier` + `Ed25519SuiteVerifier`, opt-in additive `pqc-tls` (`X25519MLKEM768`), reserved `0x06`/`0x07` envelopes, and `ai-memory keys rotate-recovery`.
  - **PG 19 Non-Superuser `pg_settings` Fix & `41/41` `asi-hard` Knobs:** Fixed non-superuser `shared_preload_includes_age` detection on PostgreSQL 19, raised `asi-hard` to `41` pinned fail-closed knobs, added `[security].require_agent_attestation` `config.toml` backing (`#10836`), `SIGHUP` mTLS/TLS/hooks hot-reload, concurrent federation catchup, async `ReadPool`, and `CancellationToken` graceful shutdown.
- **CI Velocity (`#10834`):** Accelerated Enterprise-Federation PostgreSQL CI via ephemeral per-DB `synchronous_commit = off`, migration-hash cached template DBs, and parallel non-PG residual test splitting.

> **Certified Data-Tier Provenance (`#9927`):** PostgreSQL `19.0` + Apache AGE `1.7.0`, built from upstream PG19 branch commit `c6b043d` plus upstream fix commit `06ce678d` (`apache/age#2581`) (not a tagged Apache release; upstream has no `1.7.0` release for PostgreSQL 19) + `pgvector 1.0.0`.
