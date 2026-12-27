Name:           ai-memory
Version:        1.0.5
Release:        1%{?dist}
Summary:        AI-agnostic persistent memory system — MCP server, HTTP API, and CLI
ExclusiveArch:  x86_64 aarch64

License:        Apache-2.0
URL:            https://github.com/alphaonedev/ai-memory-mcp
Source0:        https://github.com/alphaonedev/ai-memory-mcp/releases/download/v%{version}/ai-memory-x86_64-unknown-linux-gnu.tar.gz
Source1:        https://github.com/alphaonedev/ai-memory-mcp/releases/download/v%{version}/ai-memory-aarch64-unknown-linux-gnu.tar.gz

# Pre-built binary — no build dependencies needed
AutoReqProv:    no

%description
Persistent, cryptographically attested memory engine for AI agents, MCP hosts,
and federated agent fleets. 106 MCP tools (--profile full; 7 core), 111 HTTP
API routes across 97 unique paths, and 101 CLI subcommands (SAL build with
sal,sal-postgres). Schema v109 with SQLite (SQLCipher) and PostgreSQL 19.0 /
Apache AGE 1.7.0 / pgvector 1.0.0 parity, hybrid FTS5 and semantic recall,
TOON compact format, hardened asi-hard security posture (32 knobs, 25
Enterprise-Federation doctor checks), and Ed25519 write attestation.

%prep
%ifarch x86_64
tar xzf %{SOURCE0}
%endif
%ifarch aarch64
tar xzf %{SOURCE1}
%endif

%install
mkdir -p %{buildroot}%{_bindir}
install -m 0755 ai-memory %{buildroot}%{_bindir}/ai-memory

%files
%{_bindir}/ai-memory

%changelog
* Sun Dec 27 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 1.0.5-1
- v1.0.5 (Patch 5) release on schema v109 (zero schema migrations):
  Wave 1 (#10832): all 22 P0 blockers + STD1-P1-5 (SignableWrite v2, crypto
  chains, federation hardening, PG/SQLite ACID & DR, ML/HNSW/decay, corroboration);
  Wave 2 (#10849): all 56 P1 audit & 5-standards items (record-stop read-freeze,
  PG parity, atomic in-tx signed_events + key_id rotation, durable peer_reputation);
  Wave 3 (#10852, #10521, #10836): ARCH-01..13 (L0->L5 crate purity, PG SAL loops,
  116 HTTP routes / 102 paths, ai-memory-http decoupled from ai-memory-mcp),
  PQC-P1-1..4 (suite_id, SuiteVerifier, additive pqc-tls X25519MLKEM768), PG 19
  non-superuser pg_settings fix, 41 asi-hard knobs, SIGHUP hot-reload, and
  [security].require_agent_attestation config.toml backing; plus #10834 PG CI speedup
- See CHANGELOG.md for the full v1.0.5 entry

* Thu Dec 24 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 1.0.4-1
- v1.0.4 (Patch 4) release on schema v109 (zero schema migrations):
  Hardening Wave 1 (WriteClock unification across SQLite/PG links & gc_stats,
  witness head-anchor.log compaction #10418, #10416/#10417/#10430/#10753/#4871),
  atomic SQLite resolve + bare-supersedes advisory warning (#10816),
  100-agent concurrent soak harness (scripts/soak/run_100_agent_soak.py),
  per-crate L0->L5 crates.io topological publish resilience, and repeatable
  release-docs drift checker (scripts/release/sync_release_docs.py)
- See CHANGELOG.md for the full v1.0.4 entry

* Wed Dec 23 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 1.0.3-1
- v1.0.3 (Patch 3) release on schema v109 (zero schema migrations):
  14-crate publishable Rust workspace architecture (#10749 / PR #10818,
  L0->L5 DAG with 0 upward edges, 180/180 per-module coverage >= 90%,
  Stage-B crates.io workspace publish readiness), Rust 1.100.1 toolchain
  standardization (MSRV 1.98 preserved, PR #10764), PostgreSQL 19.0 +
  Apache AGE 1.7.0 + pgvector 1.0.0 upgrade (PR #10768), PgTestPool
  isolation scoping, and 18 A2A & hygiene fixes
- See CHANGELOG.md for the full v1.0.3 entry

* Thu Dec 17 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 1.0.2-1
- v1.0.2 (Patch 2) release on schema v109 (zero schema migrations):
  Phase 1 P0 performance & memory hardening (#10760: PostgreSQL UNNEST
  store_batch / CTE find_paths / parallel hybrid recall / get_batch,
  SQLite WAL read pool, O(L^2) tiktoken DoS fix with linear chunking,
  bounded tracker LRU + Arc<[f32]> embeddings + Arc<EffectivePolicy>,
  cancel-safe spawn_blocking_with_tracing), Wave-1 CI & test consolidation
  (#10758: 1,279 -> 17 domain harnesses / 22 total integration test binaries,
  PgTestPool, sharded llvm-cov, docs-only PR short-circuit), and Python SDK
  cycle break (#10750)
- See CHANGELOG.md for the full v1.0.2 entry

* Tue Dec 15 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 1.0.1-1
- v1.0.1 (Patch 1) release on schema v109 (zero schema migrations):
  13 P0 security/integrity fixes & 32/32 asi-hard (AI_MEMORY_MTLS_AGENT_BINDING=enforce),
  PG 19.0 10K recall tuning (3.84 ms P95 macOS / 17.27 ms P95 Linux, 100% R@5),
  AGE kg_query/consolidate & SQLite warmup optimizations, backwards-compatible
  recall min_score precision cutoff (MCP/HTTP/CLI, SQLite & PG 19),
  Android 64-bit ABI cleanup, glama.json/AGENTS.md, and #2635 paste-hazard gate fix
- See CHANGELOG.md for the full v1.0.1 entry

* Sun Dec 06 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 1.0.0-1
- v1.0.0 GA release: schema v109 (signed pending-action decisions at rest,
  store-scoped federation nonce claims, pull-cursor sequencing, row
  attestation funnel, session write-seal), SQLite + PostgreSQL 19.0 /
  Apache AGE 1.7.0 / pgvector 0.8.7 parity, 104 MCP tools (--profile full),
  106 HTTP API routes (92 paths), 100 CLI subcommands (sal,sal-postgres),
  v1.0.0 secure-default flips, macaroon capability tokens default-on,
  asi-hard security posture, inference-plane egress gating, three-key
  governance role separation, identity-lineage succession chain, and
  M-of-N threshold guardian key recovery
- See CHANGELOG.md for the full consolidated v1.0.0 entry

* Sun Apr 19 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 0.6.0-1
- Phase 1 complete: schema metadata, agent identity (NHI),
  agent registration, scope-based visibility, namespace standards,
  vertical promotion, horizontal forget, governance + consensus,
  pending-action approvals, budget-aware recall, hierarchy-aware recall
- Peer-mesh sync-daemon with vector clocks
- Native TLS + mTLS allowlist (Layer 1 + 2)
- v0.6.0.0 sprint: time-decay half-life, contextual recall,
  post-store LLM autonomy hooks, TS + Python SDK scaffolds,
  hardened systemd units
- 23 MCP tools, 24+ HTTP endpoints, 26+ CLI commands
- Mandatory disclosures (CHANGELOG.md): consensus breaking change (#234),
  sync-endpoint TLS requirement (#231), mTLS trust boundary (#239)

* Sun Apr 13 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 0.5.4.4-1
- Three-level rule layering (global + parent + namespace)
- License migrated from MIT to Apache-2.0
- OIN 2.0 membership, CLA
- Archive system, 23 MCP tools, configurable TTL, 14 security fixes

* Tue Apr 08 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 0.5.1-1
- Docker image on GHCR, auto-built on tag push
- Official MCP Registry published
- Dockerfile modernized: Rust 1.86, build-essential, MCP registry label
- ARM64 Linux packages fixed
- Documentation red team audit
- OpenClaw added as 9th supported AI platform
- New files: CONTRIBUTING.md, CHANGELOG.md, CODE_OF_CONDUCT.md

* Tue Apr 08 2026 AlphaOne LLC <alphaonedev@users.noreply.github.com> - 0.5.0-1
- Initial release
- MCP server with 17 tools
- HTTP API with 20 endpoints
- CLI with 25 commands
- 4 feature tiers: keyword, semantic, smart, autonomous
- Hybrid recall with FTS5 + semantic embeddings
- TOON compact format
- 97.8%% R@5 on ICLR 2025 LongMemEval benchmark
