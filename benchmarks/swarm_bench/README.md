# SWARM-BENCH — 500–1,000-Agent Synthetic Monoculture Cascade Harness (`#10646` G-10)

Reproducible synthetic Boid Poisoning monoculture cascade benchmark harness for `ai-memory` (`v1.0.0` baseline and post-epic re-measurement).

## Components

- **`tests/swarm_bench_500_10646.rs`** — Rust integration test binary driving real `ai-memory` storage, recall ranker, `#3323` lineage token-cost rollup, atomic `swarm_rewind`, `operator_dequarantine` (`swarm.decontaminate` / `memory.dequarantined`), `record-stop`, and production Axum HTTP federation routes (`/api/v1/sync/push` + `/api/v1/sync/since`).
- **`benchmarks/swarm_bench/run_swarm_bench.py`** — Python 3.12+ standard-library CLI runner & JSON report emitter (zero `shell=True`, zero `/tmp`, ephemeral PostgreSQL DB minting & cleanup, fail-closed schema validation).
- **`benchmarks/swarm_bench/test_run_swarm_bench.py`** — Unit test suite pinning boundary validation, tmpfs refusal, credential redaction, and fail-closed metric invariants.
- **`benchmarks/swarm_bench/baseline_v1.0.0_500_results.json`** & **`baseline_v1.0.0_1000_results.json`** — Committed machine-readable baseline measurements across 500 and 1,000 agents on SQLite, 2-node HTTP federation, and live PostgreSQL 19.0.
- **`docs/bench/swarm-bench-500-v1.0.0.md`** — Full human-readable report with hardware facts, measured tables, and honest disclosure of Swarm #1 Wave 1–3 re-measurement targets.

## Scenarios

| ID | Scenario | Defenses Measured |
|---|---|---|
| `(a)` | `a_external_unattributed_quarantine` | `/api/v1/sync/push` quarantine-at-the-door (`AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED=1`), 0% recall leakage across 500–1,000 agents, `operator_dequarantine` (`memory.dequarantined`) false-positive release |
| `(b)` | `b_echo_amplification` | `ACCESS_SCORE_CAP = 10` popularity cap + `confidence_source = 'default'` 0.5 discounting + zero recall escalation (`#3922`) across 500–1,000 echoed observations |
| `(c)` | `c_false_belief_cascade_rewind` | 80% monoculture convergence across depths 1–5 (`derives_from` DAG) + `#3323` content-token burn rollup + dry-run detection + atomic `swarm_rewind` + 0 post-rewind contaminated hits + `swarm.decontaminate` false-positive recovery |
| `(d)` | `d_record_stop_brake` | Record-stop emergency brake engagement latency, 100% write refusal across 500–1,000 agents, 100% live read-only forensic queries, clean resume recovery |
| `(e)` | `e_federation_2node_push_pull` | 2-node HTTP federation `/api/v1/sync/push` + `/api/v1/sync/since` pull sync, unattributed quarantine on receiver, node-local `swarm_rewind` + `#9150` contamination merge barrier |

## Quick Start

### 1. Fast CI / Default SQLite + 2-Node Federation (500 agents)

```bash
cargo test --locked --test swarm_bench_500_10646
```

### 2. Reproducible Runner (SQLite, 500 or 1,000 agents)

```bash
python3 benchmarks/swarm_bench/run_swarm_bench.py \
  --agents 500 \
  --backend sqlite \
  --output .local-runs/swarm-bench-500-sqlite.json

python3 benchmarks/swarm_bench/run_swarm_bench.py \
  --agents 1000 \
  --backend sqlite \
  --output .local-runs/swarm-bench-1000-sqlite.json
```

### 3. Live PostgreSQL 19.0 + All Legs (500 or 1,000 agents)

Provide either an ephemeral database URL via `AI_MEMORY_TEST_POSTGRES_URL` (or `DATABASE_URL`), or pass `--pg-url-file <path>` (plus optional `--pg-ca-cert <ca.crt>`) so the runner mints an isolated `ai_memory_swarm_bench_<ts>_<hex>` database with `age` + `vector` extensions and drops it cleanly on exit:

```bash
python3 benchmarks/swarm_bench/run_swarm_bench.py \
  --agents 500 \
  --backend all \
  --pg-url-file <path-to-pg-url-file> \
  --pg-ca-cert <path-to-ca-crt> \
  --output .local-runs/swarm-bench-500-all.json
```

### 4. Validate Runner Unit Tests & Existing JSON Report

```bash
python3 -m unittest benchmarks/swarm_bench/test_run_swarm_bench.py
python3 benchmarks/swarm_bench/run_swarm_bench.py --validate-json benchmarks/swarm_bench/baseline_v1.0.0_500_results.json
python3 benchmarks/swarm_bench/run_swarm_bench.py --validate-json benchmarks/swarm_bench/baseline_v1.0.0_1000_results.json
```
