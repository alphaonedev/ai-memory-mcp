# Performance Tuning Guide (`ai-memory` v1.0.0 / v1.0.1 / v1.0.2)

<!--
  Copyright 2026 AlphaOne LLC
  SPDX-License-Identifier: Apache-2.0
-->

This guide is the authoritative operational reference for tuning **`ai-memory`** across **Singleton SQLite**, **PostgreSQL 19.0 + Apache AGE + pgvector Enterprise Federation**, **Batman Active Mode (`asi-hard`)**, and **14-backend LLM/embedding retrieval tiers**. Every latency number below is measured on bare-metal release binaries (`--features sal,sal-postgres,sqlite-bundled`) with quiet-host gating (`load1 < 2.0`) and zero `/tmp` or `tmpfs` usage; see [v1.0.0-ga-benchmark-suite.md](../benchmarks/v1.0.0-ga-benchmark-suite.md) and [PERFORMANCE.md](../../PERFORMANCE.md) for the pinned CI budget contract and full peer-review replay commands.

---

## Table of Contents

1. [Measured Bare-Metal Performance Envelope](#1-measured-bare-metal-performance-envelope)
2. [PostgreSQL 19.0 + Apache AGE + pgvector Tuning](#2-postgresql-190--apache-age--pgvector-tuning)
3. [Singleton SQLite + FTS5 + HNSW Tuning](#3-singleton-sqlite--fts5--hnsw-tuning)
4. [Batman Active Mode (`asi-hard`) Attestation Tuning](#4-batman-active-mode-asi-hard-attestation-tuning)
5. [Retrieval Tiers, Token Budgets & 14-Backend LLM Tuning](#5-retrieval-tiers-token-budgets--14-backend-llm-tuning)
6. [Peer-Review Reproducibility & Verification Checklist](#6-peer-review-reproducibility--verification-checklist)

---

## 1. Measured Bare-Metal Performance Envelope

Measured on quiet bare metal (`canonical: true`, `load1 < 2.0`) comparing `v1.0.0` GA (`a372ca82e`) against `v1.0.1` (`8b9ddd5a1` + PR `#10743` PG Stage-2 `ts_rank` fix `0196707f6` / `0343926cd` on Linux x86_64 and macOS Apple Silicon):

| Workload | `v1.0.0` GA (Linux x86_64) | `v1.0.1` (Linux x86_64) | `v1.0.1` (macOS Apple Silicon) | Key Optimization |
|---|---:|---:|---:|---|
| **SQLite 1K Recall P95** | `23.46 ms` | **`5.46 ms`** *(4.3×)* | **`2.56 ms`** *(`63.33 MiB` RSS)* | Warm-cache FTS5 + observation batching (`88.98 MiB` Linux / `63.33 MiB` macOS RSS) |
| **SQLite 10K Recall P95** | `35.36 ms` | **`19.89 ms`** *(1.8×)* | **`9.83 ms`** *(`111.9` QPS steady store)* | Embedded WAL/FTS5 (`246.04 MiB` Linux daemon RSS at 10K) |
| **PG 19.0 Store P95** | `28.37 ms` | **`14.88 ms`** *(1.9×)* | **`11.43 ms`** *(`62.27 MiB` flat RSS)* | Cached governance & AGE `search_path` (`68.66 MiB` Linux / `62.27 MiB` macOS flat RSS) |
| **PG 19.0 AGE `kg_query` P95** | `11.47 ms` | **`8.77 ms`** *(1.3×)* | **`3.86 ms`** | Batched visibility + cached graph init |
| **PG 19.0 `consolidate` P95** | `29.76 ms` | **`25.63 ms`** *(1.2×)* | **`14.05 ms`** | Single-round-trip `UNNEST` tombstoning |
| **PG 19.0 10K Recall P95 (stock PG defaults)** | `153.41 ms` | **`67.58 ms`** *(2.3×; `102.62 ms` pre-PR `#10743`)* | **`19.72–24.39 ms`** | Materialized CTE + `ctid` late materialization + Stage-2 `ts_rank` |
| **PG 19.0 10K Recall P95 (`gin_clean_pending_list` + `VACUUM ANALYZE`)** | — | **`17.27 ms`** *(P50 `11.67 ms`, 8.9× vs v1.0.0)* | **`3.84 ms`** *(P50 `3.37 ms`, 6.3× vs stock)* | Eliminates pending-list scan (352 pages Linux / 496 pages macOS; `R@5 = 50/50 = 100.0%`) |
| **Batman Mode (`asi-hard`) Store Overhead** | `+214.94 ms` *(Python signer)* | **`+8.404 ms` P95** *(25.6×; sign mean `+0.48 ms`)* | **`+4.33 ms` P50** *(mean `+6.20 ms`, P95 `-5.48 ms`)* | Compiled native Rust `attest_sign` binary (`35×` faster than macOS Python signer `+154.52 ms`) |
| **Batman Mode (`asi-hard`) Recall P95 Overhead** | `+27.85 ms` | **`+2.779 ms`** *(10.0×)* | **`+0.016–0.166 ms`** | Cached posture & zero redundant policy reads |
| **Local `semantic` (`all-MiniLM-L6-v2` offline)** | — | **`32.5 ms` / `36.3 ms`** *(store / recall)* | **`20.55 ms` / `10.04 ms`** *(P95 `21.91 / 11.11 ms`)* | `$0` API cost via cached `HF_HOME` + `HF_HUB_OFFLINE=1` (`172.53 MiB` macOS RSS) |

### 1.1 `v1.0.2` (Patch 2) Bare-Metal Linux Deltas (`v1.0.1` vs. `v1.0.2`)

Measured on bare-metal Linux x86_64 (2026-12-17, TLS `verify-full` PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0 and local SQLite WAL, signed tag `v1.0.2` @ `384c42425`, zero schema migration on `v109`):

| Workload (Bare-Metal Linux x86_64) | `v1.0.1` p50 / p95 | `v1.0.2` p50 / p95 | Speedup | Change |
|---|---:|---:|---:|---|
| **64 KiB Unbroken-Payload Write** | `4,875.70` / `9,723.30 ms` | **`25.54` / `26.55 ms`** | **190.9× p50** *(366.2× p95)* | Linear `count_tokens_cl100k_linear` closes O(L²) BPE DoS |
| **PG 19.0 KG `find_paths` (4-hop CTE, 16 paths)** | `5.99` / `8.24 ms` | **`1.74` / `2.45 ms`** | **3.44× p50** *(3.36× p95)* | In-database recursive CTE replaces multi-round-trip BFS |
| **PG 19.0 `store_batch` (100 rows, `UNNEST`)** | `173.55` / `213.18 ms` | **`97.87` / `118.09 ms`** *(1,022 r/s)* | **1.77× p50** *(1.81× p95)* | SQL `UNNEST` array batching (`50` rows: `1.66×`; `10` rows: `1.22×`) |
| **PG 19.0 `get_batch` / list (50 rows)** | `9.92` / `13.10 ms` | **`7.13` / `8.13 ms`** | **1.39× p50** *(1.61× p95)* | Batched lookup replaces sequential per-ID fetches |
| **PG 19.0 Parallel Hybrid `recall` (`FTS \|\| ANN`)** | `13.87` / `19.93 ms` | **`10.61` / `14.44 ms`** | **1.31× p50** *(1.38× p95)* | Concurrent `FTS \|\| ANN` execution (`MiniLM` + `pgvector`) |
| **PG 19.0 Concurrent GET (8 workers, keep-alive)** | `3.04` / `5.32 ms` *(2,047 ops/s)* | **`2.92` / `4.92 ms`** *(2,211 ops/s)* | **1.04× p50** *(1.08× ops/s)* | Reduced lock/pool overhead under concurrent readers |
| **5-Min Sustained Load (8 agents, live MiniLM)** | — | **`96,765` ops (`322.5 ops/s`)** | **`0` errors** | GET p50 `1.95 ms` / RECALL p50 `10.25 ms`; 30s pure-recall RSS bounded ~200 MB |

> **Claims & Provenance Note:** Measurements above are self-assessed bare-metal engineering benchmarks on dedicated Linux x86_64 and macOS arm64 hosts running PostgreSQL 19.0 + Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19) + pgvector 1.0.0. See [PERFORMANCE.md](../../PERFORMANCE.md) for the CI-enforced `src/bench.rs` p95 budget contract.

---

## 2. PostgreSQL 19.0 + Apache AGE + pgvector Tuning

### 2.1 Why `memories_tsv_gin` Pending-List Management Matters Most

Live `EXPLAIN (ANALYZE, BUFFERS)` profiling on a 10,000-row PostgreSQL 19.0 corpus (`eff_10000`, 100% RAM cache hit — `Buffers: shared hit=2315`, **0 disk reads**) isolated two compounding bottlenecks in stock PostgreSQL defaults:

1. **GIN `fastupdate` pending-list accumulation (`4 MB` default):** After 10,000 inserts, `memories_tsv_gin` accumulated **352 pending-list pages** (~2.8 MB, just below PostgreSQL's `4096 kB` auto-flush threshold). Every FTS query linearly scanned those 352 pending pages:
   - Stage-1 conjunctive (`&`) `Bitmap Index Scan`: **`12.49 ms` (384 buffers) → `0.923 ms` (32 buffers)** (`13.5×` faster) immediately after `SELECT gin_clean_pending_list('memories_tsv_gin');`.
   - Stage-2 disjunctive (`|`) `Bitmap Index Scan`: **`14.14 ms` → `1.57 ms`** (`9.0×` faster).
2. **`ts_rank_cd` vs `ts_rank` on wide disjunctive (`|`) fallback stages (fixed in `v1.0.1` PR `#10743`):**
   - `ai-memory` uses progressive multi-stage FTS (`AND` → `2-of-K` pairwise → `OR`) with `WITH q AS MATERIALIZED (SELECT to_tsquery(...))` and `ctid` late materialization (`src/store/postgres/perf_10730_10732.rs`).
   - Stage 1 (`&` conjunctive and single-term queries) keeps `ts_rank_cd(m.tsv, q.tsq, 33)` to reward cover-density proximity on narrow exact matches (`0.92 ms`).
   - Stage 2/3 (`|` disjunctive fallback matching thousands of rows) uses `ts_rank(m.tsv, q.tsq, 33)` (same normalization flag `33`), cutting SQL execution from **`96.83 ms` → `15.64 ms`** (`6.2×` faster) and end-to-end HTTPS `/api/v1/recall` from **`102.62 ms` → `17.27 ms` P95 (`11.67 ms` P50)** on Linux and **`24.39 ms` → `3.84 ms` P95 (`3.37 ms` P50, `6.3×` faster)** on Apple Silicon (`496` pending-list pages cleaned, `62.27 MiB` flat daemon RSS), both at `R@5 = 50/50 (100.0%)`.

### 2.2 Recommended Production `postgresql.conf` & Index Settings

Apply these settings on production PostgreSQL 19.0 Enterprise Federation nodes (tune RAM-proportional values to your host):

```ini
# Memory (example for 16-64 GB dedicated or shared PG 19.0 host; stock 128MB is too small for >10K rows)
shared_buffers = 4GB                  # 25% of host RAM (min 1GB for production federation)
effective_cache_size = 12GB           # 50-75% of host RAM
work_mem = 32MB                       # Prevents temp-file sorts on wide recall / AGE traversals
maintenance_work_mem = 512MB          # Speeds up HNSW & GIN index builds and VACUUM

# Storage & Planner (NVMe / SSD; keep random_page_cost = 4.0 only on spinning HDD)
random_page_cost = 1.1
effective_io_concurrency = 200
jit = off                             # Avoids JIT compilation latency spikes on sub-20ms OLTP recall queries

# GIN Pending-List Control (CRITICAL for consistent <20ms FTS recall under write traffic)
gin_pending_list_limit = 256kB        # Caps pending-list linear scan to <=32 pages (default 4MB causes 12-50ms spikes)

# Autovacuum (keep planner stats and GIN pending list fresh under continuous agent writes)
autovacuum = on
autovacuum_vacuum_scale_factor = 0.05
autovacuum_analyze_scale_factor = 0.02
```

For read-heavy production clusters where steady `< 2 ms` GIN index scans matter more than peak bulk-insert rate, cap the index pending list directly (or disable `fastupdate`):

```sql
-- Option A (balanced read/write — recommended default):
ALTER INDEX memories_tsv_gin SET (gin_pending_list_limit = 256);

-- Option B (strictly read-optimized, zero pending-list jitter):
ALTER INDEX memories_tsv_gin SET (fastupdate = off);

-- Always run immediately after any bulk import or migration (>1,000 rows):
SELECT gin_clean_pending_list('memories_tsv_gin');
VACUUM ANALYZE memories;
```

### 2.3 Connection Pool & Apache AGE Graph Hygiene

- **Keep persistent pooled connections (`ai-memory serve`):** `v1.0.1` configures `search_path` (including `ag_catalog`) once per pool connection via `configure_connection_after_connect` and caches `memory_graph` existence, eliminating per-query `SET search_path` and catalog round-trips (`kg_query` P95 `8.77 ms` Linux / `3.86 ms` macOS). In `v1.0.2`, `store_batch` uses SQL `UNNEST` array batching (`1.77×` on 100 rows), `find_paths` uses recursive CTE traversal (`3.44×` on 4-hop graphs), and hybrid recall runs `FTS || ANN` concurrently (`1.31×`) — size your SQLx pool `max_connections` to at least `2×` peak concurrent hybrid recall workers.
- **Avoid external transaction-mode PgBouncer with AGE Cypher:** Apache AGE relies on session-level `search_path` and `LOAD 'age'`. Use `ai-memory`'s internal SQLx pool or session-mode pooling.
- **Monitor slow queries:** Verify your live corpus uses `Bitmap Index Scan on memories_tsv_gin` and `Tid Scan on memories` via `EXPLAIN (ANALYZE, BUFFERS)`.

---

## 3. Singleton SQLite + FTS5 + HNSW Tuning

Singleton SQLite (`--db <path>`) is the fastest zero-ops track for single-host and desktop MCP workflows (`2.56–5.46 ms` P95 at 1K rows, `9.83–19.89 ms` P95 at 10K rows; `88.98 MiB` RSS at 1K / `246.04 MiB` at 10K; `67.97 MiB` on BEAM):

- **Use persistent `ai-memory serve` / MCP stdio sessions:** One warm daemon amortizes SQLite WAL page cache and HNSW index load across thousands of tool calls (`34.3K tokens/sec` ingest on BEAM).
- **Concurrent WAL read pools & bounded memory (`v1.0.2`):** File-backed SQLite automatically opens bounded read-only WAL pools (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`: `DEFAULT_WAL_READ_POOL_SIZE = 4` in `SqliteStore::open_read_pool` and `DEFAULT_READ_POOL_SIZE = 8` in `src/handlers/read_pool.rs`) bridged through cancel-safe `spawn_blocking_with_tracing`, keeping concurrent readers off the writer mutex. Bounded LRU tracker caches, `Arc<[f32]>` shared embeddings, and `Arc<EffectivePolicy>` cached governance policies keep pure-unique-query recall RSS flat (~200 MB) and sustain `96,765` mixed ops over 5 minutes (`322.5 ops/s`, `0` errors).
- **Scale envelope & when to move to PostgreSQL 19.0:**
  - `<= 10,000` rows: sub-20 ms recall P95 on NVMe/SSD (`PERFORMANCE.md` `--scale 10000` budgets hold with wide headroom).
  - `10,000 – 100,000` rows: run `ai-memory bench --scale 100000` on your target disk and monitor p95 against your latency SLA (see `PERFORMANCE.md §Corpus-scale budgets`).
  - `> 100,000` rows or multi-writer concurrent agent swarms: migrate to **PostgreSQL 19.0 + Apache AGE + pgvector** (`docs/guides/enterprise-federation-pg19.md`).
- **Disk hygiene:** Place `--db` and backup staging on local NVMe/SSD — never on network mounts (NFS/SMB) or `/tmp`/`tmpfs`. Schedule periodic `ai-memory backup` (`VACUUM INTO`) on disk-backed storage.
- **macOS config path note:** On macOS, `ai-memory` resolves `~/.config/ai-memory/config.toml` directly; ensure your `tier` and `[reranker]` settings live there when launching isolated daemons.

---

## 4. Batman Active Mode (`asi-hard`) Attestation Tuning

Enabling full `asi-hard` cryptographic write attestation (Ed25519 signed writes + unsigned-write HTTP 403 refusal + tamper-evident hash-chained audit trail) adds **sub-millisecond cryptographic overhead** when wired correctly:

| Signer Implementation | Store P95 Overhead | Pure Ed25519 Sign Mean | Recall P95 Overhead | Recommendation |
|---|---:|---:|---:|---|
| **Compiled native Rust `attest_sign` binary** | **`+8.404 ms` P95 (Linux) / `+4.33 ms` P50 (macOS)** | **`+0.48 ms` (Linux) / `+6.20 ms` (macOS)** | **`+2.779 ms` (Linux) / `+0.016–0.166 ms` (macOS)** | **Required for production & benchmarks** (`25.6×–35×` faster) |
| Per-write Python `attest_sign_ts.py` subprocess | `+214.94 ms` (Linux) / `+154.52 ms` (macOS) | ~`156–200 ms` interpreter spawn | `+27.85 ms` | Dev/fallback only — never benchmark or run high-throughput writes through Python spawn |

- **Binary installation:** Install compiled `ai-memory` and `attest_sign` binaries into a permanent path such as `/usr/local/bin/` or `~/.local/bin/` — never point live daemons or signers into ephemeral `target/` or `~/.cache/` directories.
- **TLS certificates on Python 3.13+ / OpenSSL 3.5:** OpenSSL 3.5 enables `VERIFY_X509_STRICT` by default. Verify self-signed test CA chains include standard key identifiers or use an explicit operator PKI (ECDSA P-256 for PostgreSQL `SCRAM-SHA-256-PLUS` channel binding — never Ed25519 for PostgreSQL server TLS).

---

## 5. Retrieval Tiers, Token Budgets & 14-Backend LLM Tuning

`ai-memory` supports the full cost/intelligence spectrum in one binary (`src/llm.rs`, `docs/CONFIGURATION.md`):

| Tier | Memory-Layer API Cost | Embeddings / Ranking | Best For |
|---|---:|---|---|
| **`keyword`** | **`$0.00`** | FTS5 (SQLite) / GIN `ts_rank_cd` + `ts_rank` (PG 19.0) | Air-gap, sub-20 ms recall, `96.4% R@5` on LongMemEval-S |
| **`semantic`** *(local offline)* | **`$0.00`** | Hybrid BM25/FTS + HNSW (`all-MiniLM-L6-v2`: `32.5 / 36.3 ms` Linux; `20.55 / 10.04 ms` Apple Silicon) | Paraphrase/semantic recall across multi-year agent histories at `$0` API cost |
| **`smart` / `autonomous`** | Provider-dependent (`$0` on local Ollama/vLLM/LM Studio) | Hybrid + LLM atomisation (`memory_atomise`), auto-tagging, contradiction detection, reflection & consolidation across **14 recognized backends** (`openrouter`, `openai`, `anthropic`, `gemini`, `xai`, `mistral`, `groq`, `together`, `cerebras`, `fireworks`, `ollama`, `lmstudio`, `vllm`, custom `openai-compatible`) | Maximum multi-hop synthesis, atomic fact extraction, and automated curation |

### Operational Best Practices Validated on Multi-Year Workloads (DolphinBench)

1. **Offline local embeddings under isolated `$HOME`:** If your runner or container overrides `HOME`, explicitly export `HF_HOME=<cache>/huggingface`, `XDG_CACHE_HOME=<cache>`, and `HF_HUB_OFFLINE=1` so `semantic` mode loads cached `all-MiniLM-L6-v2` weights at `$0` network latency.
2. **Size `budget_tokens` to match session length:** Default `budget_tokens=1024–4096` works for short notes, but multi-year email/chat archives containing 1,000-token threads can saturate a 4,500-token cap after 2–9 memories (`memories_dropped > 0`). Raising `budget_tokens=12000` (`limit=25`) on pre-recall hooks eliminated mid-thread truncation and raised Morgan A/B accuracy from `60.0%` → `68.0%` on `gpt-4.1-mini` and **`80.0%`** on `gpt-5.6-luna`.
3. **Pass `force=true` for dated updates in `semantic` mode:** Semantic deduplication guards against accidental duplicate inserts (`HTTP 409 CONFLICT`), so `PostTurn` capture hooks persisting evolving dated facts should pass `force: true` and tag entries with `[YYYY-MM-DD]` timestamps.
4. **Secret screening on synthetic corpora:** Keep default `AI_MEMORY_SECRET_SCREEN_MODE=block` in production. For synthetic evaluation corpora containing mock auth/password threads, use `AI_MEMORY_SECRET_SCREEN_MODE=redact` (keeps screening active while masking credential patterns instead of dropping the session with `HTTP 400`).
5. **Production hook pattern (`PostTurn` + chronological `UserPromptSubmit`):** Capture turns deterministically via `PostTurn` hooks and pre-recall read-only context via `UserPromptSubmit` sorted chronologically (oldest → newest) so the agent always resolves superseding preferences cleanly while keeping `memory_recall` available for targeted follow-ups.
6. **Prune low-relevance tail hits with `min_score` (`v1.0.1` `#10741`):** Pass optional `min_score` on MCP `memory_recall` or HTTP `GET`/`POST /api/v1/recall` (CLI `--min-score <f64>`) to drop candidates below an inclusive finite `>= 0.0` score floor after reranking and session boost (fail-closed validation rejects `NaN`, `±Inf`, negative values, and `-0.0`; omit for the backwards-compatible `None` default) across both SQLite and PostgreSQL 19.0.

---

## 6. Peer-Review Reproducibility & Verification Checklist

Every benchmark claim in this repository is 100% reproducible from clean source with zero `/tmp` writes and fail-closed host/integrity gates:

1. **Build release binary with all certified backends:**

```bash
cargo build --release --features sal,sal-postgres,sqlite-bundled --bin ai-memory
```

2. **Verify host is quiet (`load1 < 2.0`) and run pinned CI micro-budgets:**

```bash
ai-memory bench --scale 10000 --json
```

3. **Verify all 57 benchmark harness unit tests pass offline (`$0` cost):**

```bash
mkdir -p .local-runs/bench-ut
TMPDIR="$PWD/.local-runs/bench-ut" python3 -m unittest discover -s benchmarks/v1.0.0-ga/tests -v
```

4. **Run full Tier-1 suite on SQLite (includes Batman Mode `asi-hard` overhead leg):**

```bash
python3 benchmarks/v1.0.0-ga/run_all.py \
  --binary ./target/release/ai-memory \
  --backend sqlite \
  --tier keyword \
  --out-dir .local-runs/bench-replay/sqlite
```

5. **Run full Tier-1 suite on ephemeral PostgreSQL 19.0 + AGE + pgvector (`--pg-url-file` must be `chmod 0600`, never placed on argv):**

```bash
python3 benchmarks/v1.0.0-ga/run_all.py \
  --binary ./target/release/ai-memory \
  --backend postgres \
  --pg-url-file /path/to/pg-ci.url \
  --pg-ca-cert /path/to/ca.crt \
  --tier keyword \
  --out-dir .local-runs/bench-replay/postgres
```

6. **Run all 5 Tier-2 extended suites (BEAM, STATE-Bench, LifeBench, LegalBench-RAG, BrowseComp-Plus):**

```bash
python3 benchmarks/v1.0.0-ga/eval_tier2_extended.py \
  --binary ./target/release/ai-memory \
  --backend sqlite \
  --suites all \
  --out .local-runs/bench-replay/tier2_sqlite.json
```

See [docs/benchmarks/v1.0.0-ga-benchmark-suite.md](../benchmarks/v1.0.0-ga-benchmark-suite.md) (and GitHub Pages [`benchmarks.html`](../benchmarks.html)) for pinned dataset seeds, binary SHA-256 digests, and full DolphinBench adapter replay instructions.
