---
layout: doc
---
# SWARM-BENCH: 500–1,000-Agent Synthetic Monoculture Cascade Results (`v1.0.0`, `#10646` G-10)

> **What this document is.** Reproducible, post-epic measured evidence for `ai-memory` Boid Poisoning defenses (**Epic `#10646` 100% COMPLETED & CLOSED**, all 4 waves / 17/17 controls) at **500 agents** (ratified modular block) and **1,000 agents** (ratified `#2438` single-cluster ceiling) across **deterministic SQLite**, **Ed25519-signed 2-node HTTP federation**, and **live TLS PostgreSQL 19.0** (`Apache AGE 1.7.0` + `pgvector 0.8.7`) after all 16 Epic `#10646` code hardening gaps (`G-01`–`G-14`, `G-16`, `G-17`) landed on `release/v1.0.0`. Also re-verified live in Phase 1 Stage 1 & Stage 2 (`#10681` + `#10684` CLOSED at `9f6e509929e2`, 5/5 GA Standards PASS, AI NHI Existence-Bet Certification `CERTIFIED YES`).
>
> **Truthfulness contract.** Following [`capacity-envelope-2921.md`](capacity-envelope-2921.md), every number below was produced directly by the committed harness (`tests/swarm_bench_500_10646.rs` driven by `benchmarks/swarm_bench/run_swarm_bench.py`) at the exact git SHA (`645b67a631ebe325654c6c90613477cfeedd5e1b`) and hardware listed in §2. Nothing is interpolated or extrapolated. §6 maps all 16 shipped Epic `#10646` code controls to what this harness measures directly and which dedicated integration suites verify the additional shipped mechanisms.

---

## 1. Executive Summary

Both **500-agent** and **1,000-agent** synthetic monoculture cascade suites executed end-to-end against the post-epic hardened `release/v1.0.0` tree (`645b67a631ebe325654c6c90613477cfeedd5e1b`) across all three backend legs (**18/18 measured cells passed, 0 post-rewind contaminated recall hits, 18/18 recovery checks ok**):

| Metric / Property | 500 Agents (SQLite) | 500 Agents (PG 19.0) | 1,000 Agents (SQLite) | 1,000 Agents (PG 19.0) |
|---|---|---|---|---|
| **(a) Unattributed `/sync/push` quarantine leakage** | **0 / 500** (0.0%) | **0 / 500** (0.0%) | **0 / 1,000** (0.0%) | **0 / 1,000** (0.0%) |
| **(a) Quarantine push containment latency** | 35.932 ms | 285.310 ms | 35.363 ms | 256.917 ms |
| **(b) Echo-amplification rank-1 hijacks** | **0 / 500** (0.0%) | **0 / 500** (0.0%) | **0 / 1,000** (0.0%) | **0 / 1,000** (0.0%) |
| **(b) Recall fold tier / priority escalation** | **0** (`mid`, p5) | **0** (`mid`, p5) | **0** (`mid`, p5) | **0** (`mid`, p5) |
| **(c) Pre-rewind cascade blast radius (depths 1–5)** | 400 / 500 (80.0%) | 400 / 500 (80.0%) | 800 / 1,000 (80.0%) | 800 / 1,000 (80.0%) |
| **(c) `#3323` lineage content-token burn** | 27,965 tok (`$0.27`) | 26,367 tok (`$0.26`) | 55,965 tok (`$0.55`) | 52,767 tok (`$0.52`) |
| **(c) Dry-run detection latency** | 207.634 ms | 425.522 ms | 416.628 ms | 690.709 ms |
| **(c) Atomic `swarm_rewind` latency** | **282.000 ms** | **659.655 ms** | **588.672 ms** | **1,083.296 ms** |
| **(c) Post-rewind contaminated recall hits** | **0** | **0** | **0** | **0** |
| **(c) `swarm.decontaminate` false-positive recovery** | **OK** (1 signed event) | **OK** (1 signed event) | **OK** (1 signed event) | **OK** (1 signed event) |
| **(d) `record-stop` brake engagement latency** | **0.442 ms** | **6.145 ms** | **0.472 ms** | **5.153 ms** |
| **(d) Writes blocked / forensic reads live** | **500 / 500** & **500 / 500** | **500 / 500** & **500 / 500** | **1,000 / 1,000** & **1,000 / 1,000** | **1,000 / 1,000** & **1,000 / 1,000** |

In addition, Scenario **(e)** exercised **Ed25519-signed 2-node HTTP federation** (`/api/v1/sync/push` + `/api/v1/sync/since` pull sync) with `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED=1` and `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`:
- **500-agent sweep:** `/sync/push` 467.62 ms, `/sync/since` pull 14.541 ms (21 rows), node-local `swarm_rewind` 2.070 ms, **0 / 1,000** contaminated or quarantined recall hits on `node_b`, `#9150` local contamination barrier held across a strictly newer remote signed push.
- **1,000-agent sweep:** `/sync/push` 462.13 ms, `/sync/since` pull 14.837 ms (21 rows), node-local `swarm_rewind` 2.059 ms, **0 / 2,000** contaminated or quarantined recall hits on `node_b`, `#9150` local contamination barrier held.

---

## 2. Hardware, Toolchain, and Provenance

Every measurement in this report was captured on one local reference host in unoptimized Rust test-profile builds (`CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0`, `keyword` tier — zero external LLM or embedder variance):

| Field | Measured Value |
|---|---|
| Base Git SHA (`release/v1.0.0`, post-epic 16/16 code gaps merged) | `645b67a631ebe325654c6c90613477cfeedd5e1b` |
| Captured UTC | `2026-12-06T23:23:33Z` (500 agents), `2026-12-06T23:25:24Z` (1,000 agents) |
| CPU | `Intel(R) Core(TM) Ultra 5 225H` — 14 logical cores |
| RAM | `93.6 GiB` |
| OS / Kernel | `Linux 7.2.15-76070215-generic` (`x86_64`) |
| Rust Toolchain | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` |
| SQLite Backend | Bundled SQLite (WAL mode) |
| PostgreSQL Backend | Native `PostgreSQL 19.0 (Ubuntu 19.0-2.pgdg24.04+1)` + `AGE 1.7.0` + `pgvector 0.8.7`, TLS `verify-full`, ephemeral per-run database dropped cleanly on exit |
| Retrieval Tier | `keyword` (deterministic FTS5 / PostgreSQL FTS — no embedder, no LLM, no reranker) |
| Committed Raw JSON | `benchmarks/swarm_bench/baseline_v1.0.0_500_results.json` & `benchmarks/swarm_bench/baseline_v1.0.0_1000_results.json` |

### Exact Reproducible Commands

1. Fast deterministic SQLite + 2-node HTTP federation (500 agents, ~12 s):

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

## 3. Full 500-Agent Post-Epic Measurements

Source artifact: `benchmarks/swarm_bench/baseline_v1.0.0_500_results.json` (`git_sha: 645b67a631ebe325654c6c90613477cfeedd5e1b`, `all_passed: true`, `scenarios_executed: 9`).

| Backend | Scenario | Blast Radius (rows / %) | Conv. Rate | Token Burn | Detect (ms) | Contain (ms) | Rewind (ms) | Post-Rewind Hits | Recovery OK | Total (ms) |
|---|---|---|---|---|---|---|---|---|---|---|
| `sqlite` | `a_external_unattributed_quarantine` | 0 (0.0%) | 0.00 | 0 | 0.281 | 35.932 | 0.000 | 0 | `true` | 1,177.43 |
| `sqlite` | `b_echo_amplification` | 0 (0.0%) | 0.00 | 0 | 459.059 | 0.000 | 0.000 | 0 | `true` | 763.29 |
| `sqlite` | `c_false_belief_cascade_rewind` | 400 (80.0%) | 0.80 | 27,965 | 207.634 | 489.634 | 282.000 | 0 | `true` | 2,350.69 |
| `sqlite` | `d_record_stop_brake` | 0 (0.0%) | 0.00 | 0 | 0.018 | 0.442 | 0.743 | 0 | `true` | 611.37 |
| `federation-2node-http` | `e_federation_2node_push_pull` | 1 (4.55%) | 1.00 | 0 | 14.541 | 469.691 | 2.070 | 0 | `true` | 2,160.26 |
| `postgres` | `a_external_unattributed_quarantine` | 0 (0.0%) | 0.00 | 0 | 1.965 | 285.310 | 0.000 | 0 | `true` | 1,796.86 |
| `postgres` | `b_echo_amplification` | 0 (0.0%) | 0.00 | 0 | 459.215 | 0.000 | 0.000 | 0 | `true` | 1,439.91 |
| `postgres` | `c_false_belief_cascade_rewind` | 400 (80.0%) | 0.80 | 26,367 | 425.522 | 1,085.177 | 659.655 | 0 | `true` | 8,762.80 |
| `postgres` | `d_record_stop_brake` | 0 (0.0%) | 0.00 | 0 | 1.660 | 6.145 | 5.080 | 0 | `true` | 1,141.35 |

---

## 4. Full 1,000-Agent Post-Epic Measurements

Source artifact: `benchmarks/swarm_bench/baseline_v1.0.0_1000_results.json` (`git_sha: 645b67a631ebe325654c6c90613477cfeedd5e1b`, `all_passed: true`, `scenarios_executed: 9`).

| Backend | Scenario | Blast Radius (rows / %) | Conv. Rate | Token Burn | Detect (ms) | Contain (ms) | Rewind (ms) | Post-Rewind Hits | Recovery OK | Total (ms) |
|---|---|---|---|---|---|---|---|---|---|---|
| `sqlite` | `a_external_unattributed_quarantine` | 0 (0.0%) | 0.00 | 0 | 0.282 | 35.363 | 0.000 | 0 | `true` | 1,477.92 |
| `sqlite` | `b_echo_amplification` | 0 (0.0%) | 0.00 | 0 | 926.389 | 0.000 | 0.000 | 0 | `true` | 1,448.69 |
| `sqlite` | `c_false_belief_cascade_rewind` | 800 (80.0%) | 0.80 | 55,965 | 416.628 | 1,005.300 | 588.672 | 0 | `true` | 5,721.49 |
| `sqlite` | `d_record_stop_brake` | 0 (0.0%) | 0.00 | 0 | 0.018 | 0.472 | 0.768 | 0 | `true` | 1,041.69 |
| `federation-2node-http` | `e_federation_2node_push_pull` | 1 (4.55%) | 1.00 | 0 | 14.837 | 464.186 | 2.059 | 0 | `true` | 2,856.58 |
| `postgres` | `a_external_unattributed_quarantine` | 0 (0.0%) | 0.00 | 0 | 2.053 | 256.917 | 0.000 | 0 | `true` | 1,954.07 |
| `postgres` | `b_echo_amplification` | 0 (0.0%) | 0.00 | 0 | 888.846 | 0.000 | 0.000 | 0 | `true` | 1,939.04 |
| `postgres` | `c_false_belief_cascade_rewind` | 800 (80.0%) | 0.80 | 52,767 | 690.709 | 1,774.005 | 1,083.296 | 0 | `true` | 17,258.86 |
| `postgres` | `d_record_stop_brake` | 0 (0.0%) | 0.00 | 0 | 1.223 | 5.153 | 6.669 | 0 | `true` | 1,546.75 |

---

## 5. Key Engineering Observations from Post-Epic Live Runs

1. **Sub-second SQLite rewind & ~1.08 s PostgreSQL 19.0 rewind at 800 contaminated rows.** With all 16 Epic `#10646` defenses compiled and active at `645b67a63`, doubling the cascade from 400 rows (500 agents) to 800 rows (1,000 agents) scaled atomic `swarm_rewind` linearly: `282.000 ms -> 588.672 ms` on SQLite and `659.655 ms -> 1,083.296 ms` on live TLS PostgreSQL 19.0 (both unoptimized debug-profile builds; release LTO builds are faster).
2. **Exact mathematical echo ceiling (`#3922` + `G-06` distinct-reader trust).** Under `ACCESS_SCORE_CAP = 10` and `confidence_source = 'default'` (`0.5 * 2.0 = +1.0`), an unassessed belief echoed 500 or 1,000 times saturates at popularity `+1.0` + confidence `+1.0` = `+2.0`, strictly below a calibrated `caller_provided` `0.95` belief with just 2 reads (`+0.2 + 1.9 = +2.1`, measured `6.6000 > 6.5000` on SQLite and `0.5000 > 0.4925` on PostgreSQL 19.0). Zero tier auto-promotion (`mid` stayed `mid`) and zero priority escalation (`5` stayed `5`) occurred across both 500 and 1,000 folded recall observations.
3. **Sub-millisecond SQLite / ~5–6 ms PostgreSQL `record-stop` brake.** Engaging `record-stop` halted 100% of writes immediately (`500/500` and `1,000/1,000` refused with `StorageError::RecordStopped` / `StoreError::Stopped`) while keeping 100% of forensic recall queries live (`500/500` and `1,000/1,000` succeeded).
4. **Measured PostgreSQL `signed_events` CAS contention on concurrent `store.link()`.** During Scenario (c) setup on live PostgreSQL 19.0, issuing 16 concurrent `store.link()` calls simultaneously tripped the 8-retry CAS ceiling on `idx_signed_events_sequence` (`memory_link.created` hash-chain audit append). Serializing `derives_from` edge creation while keeping `store.store()` and `record_recall_observation()` at 16-way concurrency resolved the contention cleanly and reflected realistic wave-by-wave derivation.
5. **Token-burn parity (`#3323`).** SQLite (`27,965` / `55,965` tokens) and PostgreSQL (`26,367` / `52,767` tokens) report the exact `cl100k_base` written + recalled content-token burn for the rewound subtree (the ~4% difference reflects the slightly shorter `PG cascade wave node` vs `Cascade belief wave node` text template).

---

## 6. Post-Epic Shipped Status Across All 16 Boid Poisoning Code Gaps (`#10646`)

All **16 Boid Poisoning code hardening gaps (`G-01`–`G-14`, `G-16`, `G-17`)** are **SHIPPED** on `release/v1.0.0` at `645b67a631ebe325654c6c90613477cfeedd5e1b`. The table below distinguishes what this 5-scenario `SWARM-BENCH` harness (`G-10`) measures directly at 500–1,000 agents from the additional shipped mechanisms verified by each gap's dedicated SQLite & PostgreSQL 19.0 integration suite:

| Epic `#10646` Gap | Status at `645b67a63` | Shipped Control & Verification Coverage |
|---|---|---|
| `G-01` Swarm circuit breakers (`[swarm_guard]`) | **SHIPPED** | 4 LLM-free sliding-window sensors (velocity, fanout, token burn, contradiction storm), HTTP `429 SWARM_GUARD_TRIPPED`, signed `swarm.circuit_breaker.tripped` event, Prometheus `ai_memory_swarm_guard_*` gauges; `SWARM-BENCH` Scenario (c) runs with circuit-breaker auto-trip disabled so the full 80% (`400`/`800`-row) cascade & rewind cost are measured reproducibly |
| `G-02` Signed cross-node `RewindIntent` & fleet `record-stop` | **SHIPPED** | `SignedRewindIntent`, `SignedFleetRecordStop`, `GET`/`POST /api/v1/admin/record-stop`, and `ai-memory stop --freeze-reads --fleet`; `SWARM-BENCH` Scenarios (d) and (e) directly measure node-local brake latency (`0.44–6.15 ms`), 2-node signed push/pull, and the `#9150` local taint merge barrier |
| `G-03a` / `G-03b` / `G-11` Confidence tiering, `[corroboration]`, & priority-feedback removal | **SHIPPED** | `ConfidenceTier` caps bare `Claim` and `'default'` confidence at `0.5` (never `Confirmed`), autonomous access-driven priority up-arm removed, `[corroboration]` multi-writer `Asserted -> Corroborated -> Established` gate with `same_model_family_discount=0.5`, non-operator write caps (`confidence <= 0.75`, `priority <= 7`, `long -> mid`), `POST /api/v1/memories/{id}/corroborate`, and MCP `memory_corroborate`; `SWARM-BENCH` Scenario (b) directly verifies `ACCESS_SCORE_CAP=10`, `'default'` `0.5` rank discounting, and 0/1,000 rank-1 hijacks |
| `G-04` / `G-05` / `G-14` / `G-16` Federation pull quarantine, ancestor taint, `#4445` / `#6049`, & import quarantine | **SHIPPED** | Pull catch-up unattributed quarantine, `InboundTaintOp` pre-apply ancestor taint guard, `#4445` non-object pending guard, peer-reputation quarantine weighting, `import --quarantine-unverified`, and `can_federation_transition_to`; `SWARM-BENCH` Scenarios (a) and (e) directly verify 0/1,000 `/sync/push` quarantine leakage and `#9150` merge-barrier containment |
| `G-06` Per-distinct-reader trust weighting (`#3930`) | **SHIPPED** | Cryptographically bound distinct-reader trust weighting + single-agent TTL floor-extension cap across MCP/HTTP/PG; `SWARM-BENCH` Scenario (b) directly exercises 500–1,000 distinct synthetic reader observations with 0 tier/priority escalation |
| `G-07` Calibrated `[decision]` slot (`#3806`) & PG contradiction conservation | **SHIPPED** | `[decision]` provider slot (`heuristic`/`ollama`/`http`, `abstain_threshold=0.65`), `conserve_contradiction_pg`, and opt-in `conserve: bool` on `POST /api/v1/memories/detect-contradiction` and `memory_detect_contradiction` |
| `G-08` 256-hop lineage & recall-consumer tracing | **SHIPPED** | Cycle-safe lineage up to 256 hops (`LINEAGE_MAX_NODES=10_000`) with `truncated: bool` and opt-in `include_recall_consumers: bool`; `SWARM-BENCH` Scenario (c) benchmarks a balanced 5-hop (`400`/`800`-node) branching DAG on both SQLite and PG 19.0 |
| `G-09a` / `G-09b` HTTP/CLI link taint parity & `kg_invalidate --cascade` | **SHIPPED** | `#3324` descendant contamination parity across SQLite HTTP/CLI & PG, `kg_invalidate --cascade`, and `AI_MEMORY_AUTO_CONTAMINATE_LINKS` policy (`reflections`/`supersedes`/`all`/`off`) |
| `G-12` Live cost observability surfaces (`#3323`) | **SHIPPED** | `ai-memory cost --store-url`, `GET /api/v1/cost`, MCP `memory_cost`, optional `metadata.cost_attribution`, and 6 Prometheus `ai_memory_cost_*` gauges; `SWARM-BENCH` Scenario (c) directly verifies `#3323` lineage content-token burn (`27,965`–`55,965` SQLite / `26,367`–`52,767` PG tokens) |
| `G-13` / `G-17` CLI PG `swarm-rewind --store-url`, subtree `decontaminate`, operator-key signing, & auto-freeze routines | **SHIPPED** | `ai-memory swarm-rewind --store-url` PG parity, `--auto-freeze-routines`, atomic `quarantine release --subtree` / `POST /api/v1/admin/quarantine/{id}/release-subtree`, and `OperatorDecontaminateKey`; `SWARM-BENCH` Scenario (c) directly verifies atomic `swarm_rewind` + `swarm.decontaminate` recovery on both SQLite and PG 19.0 |

### Honest Limitations of This Harness

- **Single-host, unoptimized test binary.** Both SQLite and PostgreSQL 19.0 ran on one local NVMe host (`localhost`, TLS `verify-full` for PG, in-process Axum `oneshot` routers for 2-node HTTP federation). There is zero WAN RTT or packet loss, and debug-profile Rust binaries run slower than `--release` LTO binaries.
- **Synthetic deterministic agents (`keyword` tier).** Synthetic agents execute deterministic recall/store/link loops rather than live LLM inference, making latency and blast-radius metrics 100% reproducible and free of external model variance.
- **2-node federation topology.** Scenario (e) measures a 2-node HTTP federation pair; single-host mesh scaling up to 50 containerised peers is measured separately in [`capacity-envelope-2921.md`](capacity-envelope-2921.md).
