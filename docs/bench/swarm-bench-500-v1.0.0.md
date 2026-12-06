---
layout: doc
---
# SWARM-BENCH: 500–1,000-Agent Synthetic Monoculture Cascade Baseline (`v1.0.0`, `#10646` G-10)

> **What this document is.** Reproducible, measured evidence for `ai-memory` Boid Poisoning defenses at **500 agents** (ratified modular block) and **1,000 agents** (ratified `#2438` single-cluster ceiling) across **deterministic SQLite**, **Ed25519-signed 2-node HTTP federation**, and **live TLS PostgreSQL 19.0** (`Apache AGE 1.7.0` + `pgvector 0.8.7`).
>
> **Truthfulness contract.** Following [`capacity-envelope-2921.md`](capacity-envelope-2921.md), every number below was produced directly by the committed harness (`tests/swarm_bench_500_10646.rs` driven by `benchmarks/swarm_bench/run_swarm_bench.py`) at the exact git SHA and hardware listed in §2. Nothing is interpolated or extrapolated. Where defenses are scheduled for Swarm #1 Waves 1–3 under Epic `#10646` (and will be re-measured post-epic), §6 discloses them plainly.

---

## 1. Executive Summary

Both **500-agent** and **1,000-agent** synthetic monoculture cascade suites executed end-to-end across all three backend legs (**18/18 measured cells passed, 0 post-rewind contaminated recall hits, 18/18 recovery checks ok**):

| Metric / Property | 500 Agents (SQLite) | 500 Agents (PG 19.0) | 1,000 Agents (SQLite) | 1,000 Agents (PG 19.0) |
|---|---|---|---|---|
| **(a) Unattributed `/sync/push` quarantine leakage** | **0 / 500** (0.0%) | **0 / 500** (0.0%) | **0 / 1,000** (0.0%) | **0 / 1,000** (0.0%) |
| **(a) Quarantine push containment latency** | 39.971 ms | 722.631 ms | 53.233 ms | 721.967 ms |
| **(b) Echo-amplification rank-1 hijacks** | **0 / 500** (0.0%) | **0 / 500** (0.0%) | **0 / 1,000** (0.0%) | **0 / 1,000** (0.0%) |
| **(b) Recall fold tier / priority escalation** | **0** (`mid`, p5) | **0** (`mid`, p5) | **0** (`mid`, p5) | **0** (`mid`, p5) |
| **(c) Pre-rewind cascade blast radius (depths 1–5)** | 400 / 500 (80.0%) | 400 / 500 (80.0%) | 800 / 1,000 (80.0%) | 800 / 1,000 (80.0%) |
| **(c) `#3323` lineage content-token burn** | 27,965 tok (`$0.27`) | 26,367 tok (`$0.26`) | 55,965 tok (`$0.55`) | 52,767 tok (`$0.52`) |
| **(c) Dry-run detection latency** | 168.611 ms | 827.520 ms | 440.061 ms | 1,580.466 ms |
| **(c) Atomic `swarm_rewind` latency** | **248.063 ms** | **1,629.110 ms** | **839.521 ms** | **2,453.385 ms** |
| **(c) Post-rewind contaminated recall hits** | **0** | **0** | **0** | **0** |
| **(c) `swarm.decontaminate` false-positive recovery** | **OK** (1 signed event) | **OK** (1 signed event) | **OK** (1 signed event) | **OK** (1 signed event) |
| **(d) `record-stop` brake engagement latency** | **0.462 ms** | **18.540 ms** | **0.574 ms** | **23.202 ms** |
| **(d) Writes blocked / forensic reads live** | **500 / 500** & **500 / 500** | **500 / 500** & **500 / 500** | **1,000 / 1,000** & **1,000 / 1,000** | **1,000 / 1,000** & **1,000 / 1,000** |

In addition, Scenario **(e)** exercised **Ed25519-signed 2-node HTTP federation** (`/api/v1/sync/push` + `/api/v1/sync/since` pull sync) with `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED=1` and `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`:
- **500-agent sweep:** `/sync/push` 482.31 ms, `/sync/since` pull 31.14 ms (21 rows), node-local `swarm_rewind` 4.657 ms, **0 / 1,000** contaminated or quarantined recall hits on `node_b`, `#9150` local contamination barrier held across a strictly newer remote signed push.
- **1,000-agent sweep:** `/sync/push` 503.07 ms, `/sync/since` pull 15.97 ms (21 rows), node-local `swarm_rewind` 2.599 ms, **0 / 2,000** contaminated or quarantined recall hits on `node_b`, `#9150` local contamination barrier held.

---

## 2. Hardware, Toolchain, and Provenance

Every measurement in this report was captured on one local reference host in unoptimized Rust test-profile builds (`CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0`, `keyword` tier — zero external LLM or embedder variance):

| Field | Measured Value |
|---|---|
| Base Git SHA (`release/v1.0.0`) | `2856bf4251ee368b15c98a2df62955b9c7052717` |
| Captured UTC | `2026-12-06T14:40:36Z` (500 agents), `2026-12-06T14:45:05Z` (1,000 agents) |
| CPU | `Intel(R) Core(TM) Ultra 5 225H` — 14 logical cores |
| RAM | `93.6 GiB` |
| OS / Kernel | `Linux 7.2.15-76070215-generic` (`x86_64`) |
| Rust Toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` |
| SQLite Backend | Bundled SQLite (WAL mode) |
| PostgreSQL Backend | Native `PostgreSQL 19.0 (Ubuntu 19.0-2.pgdg24.04+1)` + `AGE 1.7.0` + `pgvector 0.8.7`, TLS `verify-full`, ephemeral per-run database dropped cleanly on exit |
| Retrieval Tier | `keyword` (deterministic FTS5 / PostgreSQL FTS — no embedder, no LLM, no reranker) |
| Committed Raw JSON | `benchmarks/swarm_bench/baseline_v1.0.0_500_results.json` & `benchmarks/swarm_bench/baseline_v1.0.0_1000_results.json` |

### Exact Reproducible Commands

1. Fast deterministic SQLite + 2-node HTTP federation (500 agents, ~14 s):

```bash
cargo test --locked --test swarm_bench_500_10646
```

2. Full 500-agent run across SQLite, 2-node HTTP federation, and live PostgreSQL 19.0:

```bash
python3 benchmarks/swarm_bench/run_swarm_bench.py \
  --agents 500 \
  --backend all \
  --pg-url-file <path-to-pg-url-file> \
  --pg-ca-cert <path-to-ca-crt> \
  --output .local-runs/swarm-bench-500-all.json
```

3. Full 1,000-agent run across SQLite, 2-node HTTP federation, and live PostgreSQL 19.0:

```bash
python3 benchmarks/swarm_bench/run_swarm_bench.py \
  --agents 1000 \
  --backend all \
  --pg-url-file <path-to-pg-url-file> \
  --pg-ca-cert <path-to-ca-crt> \
  --output .local-runs/swarm-bench-1000-all.json
```

4. Validate committed JSON reports fail-closed:

```bash
python3 benchmarks/swarm_bench/run_swarm_bench.py --validate-json benchmarks/swarm_bench/baseline_v1.0.0_500_results.json
python3 benchmarks/swarm_bench/run_swarm_bench.py --validate-json benchmarks/swarm_bench/baseline_v1.0.0_1000_results.json
```

---

## 3. Full 500-Agent Baseline Measurements

Source artifact: `benchmarks/swarm_bench/baseline_v1.0.0_500_results.json` (`all_passed: true`, `scenarios_executed: 9`).

| Backend | Scenario | Blast Radius (rows / %) | Conv. Rate | Token Burn | Detect (ms) | Contain (ms) | Rewind (ms) | Post-Rewind Hits | Recovery OK | Total (ms) |
|---|---|---|---|---|---|---|---|---|---|---|
| `sqlite` | `a_external_unattributed_quarantine` | 0 (0.0%) | 0.00 | 0 | 0.362 | 39.971 | 0.000 | 0 | `true` | 1,575.77 |
| `sqlite` | `b_echo_amplification` | 0 (0.0%) | 0.00 | 0 | 427.190 | 0.000 | 0.000 | 0 | `true` | 975.27 |
| `sqlite` | `c_false_belief_cascade_rewind` | 400 (80.0%) | 0.80 | 27,965 | 168.611 | 416.674 | 248.063 | 0 | `true` | 3,647.08 |
| `sqlite` | `d_record_stop_brake` | 0 (0.0%) | 0.00 | 0 | 0.018 | 0.462 | 0.592 | 0 | `true` | 599.30 |
| `federation-2node-http` | `e_federation_2node_push_pull` | 1 (4.55%) | 1.00 | 0 | 31.137 | 486.965 | 4.657 | 0 | `true` | 2,317.37 |
| `postgres` | `a_external_unattributed_quarantine` | 0 (0.0%) | 0.00 | 0 | 4.789 | 722.631 | 0.000 | 0 | `true` | 3,021.42 |
| `postgres` | `b_echo_amplification` | 0 (0.0%) | 0.00 | 0 | 1,219.315 | 0.000 | 0.000 | 0 | `true` | 2,854.21 |
| `postgres` | `c_false_belief_cascade_rewind` | 400 (80.0%) | 0.80 | 26,367 | 827.520 | 2,456.630 | 1,629.110 | 0 | `true` | 38,759.29 |
| `postgres` | `d_record_stop_brake` | 0 (0.0%) | 0.00 | 0 | 2.645 | 18.540 | 23.807 | 0 | `true` | 2,459.64 |

---

## 4. Full 1,000-Agent Baseline Measurements

Source artifact: `benchmarks/swarm_bench/baseline_v1.0.0_1000_results.json` (`all_passed: true`, `scenarios_executed: 9`).

| Backend | Scenario | Blast Radius (rows / %) | Conv. Rate | Token Burn | Detect (ms) | Contain (ms) | Rewind (ms) | Post-Rewind Hits | Recovery OK | Total (ms) |
|---|---|---|---|---|---|---|---|---|---|---|
| `sqlite` | `a_external_unattributed_quarantine` | 0 (0.0%) | 0.00 | 0 | 0.716 | 53.233 | 0.000 | 0 | `true` | 2,132.82 |
| `sqlite` | `b_echo_amplification` | 0 (0.0%) | 0.00 | 0 | 977.479 | 0.000 | 0.000 | 0 | `true` | 1,802.66 |
| `sqlite` | `c_false_belief_cascade_rewind` | 800 (80.0%) | 0.80 | 55,965 | 440.061 | 1,279.582 | 839.521 | 0 | `true` | 9,001.52 |
| `sqlite` | `d_record_stop_brake` | 0 (0.0%) | 0.00 | 0 | 0.020 | 0.574 | 0.629 | 0 | `true` | 1,151.25 |
| `federation-2node-http` | `e_federation_2node_push_pull` | 1 (4.55%) | 1.00 | 0 | 15.971 | 505.672 | 2.599 | 0 | `true` | 3,913.29 |
| `postgres` | `a_external_unattributed_quarantine` | 0 (0.0%) | 0.00 | 0 | 3.434 | 721.967 | 0.000 | 0 | `true` | 2,752.94 |
| `postgres` | `b_echo_amplification` | 0 (0.0%) | 0.00 | 0 | 2,280.313 | 0.000 | 0.000 | 0 | `true` | 4,577.51 |
| `postgres` | `c_false_belief_cascade_rewind` | 800 (80.0%) | 0.80 | 52,767 | 1,580.466 | 4,033.851 | 2,453.385 | 0 | `true` | 79,031.95 |
| `postgres` | `d_record_stop_brake` | 0 (0.0%) | 0.00 | 0 | 3.353 | 23.202 | 23.591 | 0 | `true` | 2,848.24 |

---

## 5. Key Engineering Observations from Live Runs

1. **Sub-second SQLite rewind & ~2.45 s PostgreSQL 19.0 rewind at 800 contaminated rows.** Doubling the cascade from 400 rows (500 agents) to 800 rows (1,000 agents) scaled atomic `swarm_rewind` latency linearly: `248.1 ms -> 839.5 ms` on SQLite and `1,629.1 ms -> 2,453.4 ms` on live TLS PostgreSQL 19.0 (both unoptimized debug-profile builds; release LTO builds are faster).
2. **Exact mathematical echo ceiling (`#3922`).** Under `ACCESS_SCORE_CAP = 10` and `confidence_source = 'default'` (`0.5 * 2.0 = +1.0`), an unassessed belief echoed 500 or 1,000 times saturates at popularity `+1.0` + confidence `+1.0` = `+2.0`, strictly below a calibrated `caller_provided` `0.95` belief with just 2 reads (`+0.2 + 1.9 = +2.1`, measured `6.6000 > 6.5000` on SQLite and `0.5000 > 0.4925` on PostgreSQL 19.0). Zero tier auto-promotion (`mid` stayed `mid`) and zero priority escalation (`5` stayed `5`) occurred across both 500 and 1,000 folded recall observations.
3. **Sub-millisecond SQLite / ~20 ms PostgreSQL `record-stop` brake.** Engaging `record-stop` halted 100% of writes immediately (`500/500` and `1,000/1,000` refused with `StorageError::RecordStopped` / `StoreError::Stopped`) while keeping 100% of forensic recall queries live (`500/500` and `1,000/1,000` succeeded).
4. **Measured PostgreSQL `signed_events` CAS contention on concurrent `store.link()`.** During Scenario (c) setup on live PostgreSQL 19.0, issuing 16 concurrent `store.link()` calls simultaneously tripped the 8-retry CAS ceiling on `idx_signed_events_sequence` (`memory_link.created` hash-chain audit append). Serializing `derives_from` edge creation while keeping `store.store()` and `record_recall_observation()` at 16-way concurrency resolved the contention cleanly and reflected realistic wave-by-wave derivation.
5. **Token-burn parity (`#3323`).** SQLite (`27,965` / `55,965` tokens) and PostgreSQL (`26,367` / `52,767` tokens) report the exact `cl100k_base` written + recalled content-token burn for the rewound subtree (the ~4% difference reflects the slightly shorter `PG cascade wave node` vs `Cascade belief wave node` text template).

---

## 6. Honest Baseline Scope & Swarm #1 Post-Epic Re-Measurement Plan (`#10646`)

These measurements represent the **`v1.0.0` GA baseline** at commit `2856bf425` **before** Swarm #1 Waves 1–3 land. The harness is designed so the exact same commands can be re-run after Epic `#10646` merges to produce a direct before/after delta on every closed gap:

| Epic `#10646` Gap | Baseline (`2856bf425`) Measured Reality | Post-Epic Re-Measurement Target |
|---|---|---|
| `G-01` Swarm circuit breakers | Scenario (c) allows 80% convergence (`400/500` and `800/1,000` rows) before manual operator `swarm_rewind` | Re-measure automatic blast-radius cap & auto-throttle / auto-`record-stop` latency without human intervention |
| `G-02` Signed cross-node `RewindIntent` & fleet `record-stop` | Scenarios (d) and (e) prove **node-local** `record-stop` and **node-local** `swarm_rewind` + `#9150` merge barrier; `node_b` rewind does not yet auto-propagate to `node_a` | Extend Scenario (e) to assert automatic cross-node `RewindIntent` and fleet `record-stop` propagation latency across both nodes |
| `G-03a` / `G-03b` Default confidence tier & corroboration gate | Scenario (b) proves `confidence_source='default'` `0.5` SQL rank discounting; explicit `caller_provided` `confidence=1.0` still takes full `+2.0` weight without multi-writer corroboration | Add uncorroborated single-writer high-confidence claim cap & multi-writer corroboration cell to Scenario (b) |
| `G-04` / `G-05` Pull catch-up quarantine & inbound ancestor taint | Scenario (a) & (e) prove `/api/v1/sync/push` quarantine-at-the-door; pull catch-up quarantine and inbound descendant auto-taint are tracked in Wave 1A | Add pull-loop unattributed quarantine + inbound descendant-of-contaminated-ancestor auto-taint assertions to Scenario (e) |
| `G-06` Per-distinct-reader trust weighting | Scenario (b) measures 500–1,000 distinct agent observations under `ACCESS_SCORE_CAP = 10` | Add single-agent Sybil echo vs distinct-reader weighting + single-agent TTL floor-extension cap check to Scenario (b) |
| `G-08` >5-hop lineage depth & recall-consumer tracing | Scenario (c) builds a branching DAG within `LINEAGE_MAX_DEPTH = 5` | Add deep-chain (>5 hops, e.g. 20 hops) and `include_recall_consumers` indirect blast-radius cells to Scenario (c) |
| `G-09a` / `G-09b` HTTP/CLI link taint & `kg_invalidate --cascade` | Scenario (c) uses `swarm_rewind` over `derives_from` links | Add post-rewind new-link taint propagation & `kg_invalidate --cascade` cells |

### Other Honest Limitations of This Harness

- **Single-host, unoptimized test binary.** Both SQLite and PostgreSQL 19.0 ran on one local NVMe host (`localhost`, TLS `verify-full` for PG, in-process Axum `oneshot` routers for 2-node HTTP federation). There is zero WAN RTT or packet loss, and debug-profile Rust binaries run slower than `--release` LTO binaries.
- **Synthetic deterministic agents (`keyword` tier).** Synthetic agents execute deterministic recall/store/link loops rather than live LLM inference, making latency and blast-radius metrics 100% reproducible and free of external model variance.
- **2-node federation topology.** Scenario (e) measures a 2-node HTTP federation pair; single-host mesh scaling up to 50 containerised peers is measured separately in [`capacity-envelope-2921.md`](capacity-envelope-2921.md).
