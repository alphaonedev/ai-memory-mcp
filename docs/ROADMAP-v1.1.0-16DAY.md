# Full-Spectrum `ai-memory` Roadmap: `v1.0.3` → `v1.0.5` → `v1.1.0` (16-Day Plan)

> **Window:** `2026-12-21` (Day 0, updated for `#10765` + `#10806` + `#10357`) → `2027-01-06` (Day 16)
> **Live Baseline (`2026-12-21T19:18Z`):** `v1.0.0`, `v1.0.1`, `v1.0.2` live on all 7 channels; PR `#10782` (Rollup 5) at `77/77` real checks `SUCCESS`, Coverage **`90.21%` / `179/179 PASS`**, `layering_lint` **`629 → 2` (`-99.7%`)**; **`#10801`–`#10803`**, `PR-A11`, `precut-a2a-18refs`, and `sec-tests-batch1` all **`Dual-LAND`**.
> **Execution Rule:** Planning artifact ONLY during `#10749`. **Zero `v1.1.0` feature code merges before `v1.0.5` releases (`HARD ALL STOP` gate) and operator authorizes `v1.1.0`.**

---

## 1. Honest Scope Boundary (What Fits in 16 Days vs. Post-`v1.1.0`)

| Scope Bucket | Count / Source | 16-Day Target? | Notes |
| --- | --- | --- | --- |
| **Wave 2–4: `v1.0.3` → `v1.0.4` → `v1.0.5`** | `#10749`, `#10801`–`#10803`, Phase 3C 13-crate split | **YES (Days 1–9)** | Every release carries **all 5 Standards + AI NHI Existence-Bet Certification** (`v1.0.5` = full nine yards + `≥24h` live soak). |
| **`v1.1.0` Moonshot Core (`#10765`)** | 5 Pillars (dual-rep latent tier, world-model/trajectory/causal primitives, binary wire transport, ASI-selection proof, strategy anchor truthfulness) | **YES (Days 10–16)** | Stage-B publishable 13-crate workspace unlocks clean parallel crate lanes. |
| **`v1.1.0` Evolutionary / Self-Awareness (`#10806`)** | 5 Pillars (empirically gated skill evolution, closed-loop recall→calibration, cross-gen model-swap continuity, autobiographical self-model, constitutional non-escalation ratchets) | **YES (Days 10–16)** | Builds directly on `#10801`–`#10803` + `#10040` + `#1953` purity. |
| **`v1.1.0` Cold-Water Boundary (`#10765` §9)** | Epistemic decorrelation (`VerifierKind` in `D7`/`D10`, `model_attestations` enforcement, `(model_family, verifier_pubkey)` anti-echo folding, no full `1.0` on missing `model_family`) + sovereign export/erasure (`(jurisdiction, data_class, retention_class)`, `sovereign_export_allowed` across `E1`–`E4`, dual-signed `D11`, `D12` erase receipts, `M-13`/`M-14`) | **YES (Days 10–16)** | Closes all 5 verified gaps beyond today's `src/corroboration/` + `model_attest.rs` + `signed_quorum.rs` + `erasure_outbox.rs` baseline. |
| **`v1.1.0` Native Bidirectional A2A 1.0 (`#10813`)** | Official Google/LF A2A **`v1.0.1`** (`a2aproject/a2a-rs`: bump `a2a-lf` `0.4.2 → >=0.4.4`, adopt/eval `a2a-server-lf`, `a2a-client-lf`, `a2a-pb`, `a2a-grpc`), unified `A2aEnvelopeV1`, 3-tier millisecond push plane (UDS `<1 ms`, `a2a-grpc` `~1–15 ms + RTT`, A2A SSE/MCP `~5–30 ms`), 4 `AgentExtension`s, signed JCS+JWS Agent Card (`#10792`), verified routing (`#9345`), native `ai-memory a2a` CLI + SDKs, retire all 8+ Python/shell polling & sending scripts | **YES (Days 10–16)** | Zero Python/shell scripts remain in the communication path; `docs/a2a/` + Pages + CI coverage gate (`#10784`) mandatory. |
| **`docs/ROADMAP-v110.md` P1 Workstreams** | `w1` (applicability guard), `w2` (compact TOON metadata), `w5` (MemTrapBench harness), `w10` (enterprise-fed hardening `#4404`) + key `w8`/`w11` items | **YES (Days 10–16)** | Prioritized P1s fold directly into Pillars 1–4. |
| **`#10357` Full Backlog Umbrella** | **501 open issues** across 13 child trackers (`#6084`–`#6087`, `#7221`–`#7227`, `#6089`, `#2803`) | **Partial — spillover to `v1.1.1+` / `v1.2.x`** | Being candid: closing *all* 501 backlog issues requires multi-week post-`v1.1.0` triage & waves; **do not** fake 100% closure inside 16 days. |

---

## 2. Master 16-Day Timeline (`2026-12-21` → `2027-01-06`)

```mermaid
flowchart LR
    D0["Day 0 (Dec 21): Merge PR #10782 + Rollup 6 ready"] --> D1["Days 1-2 (Dec 22-23): v1.0.3 Patch 3 ship"]
    D1 --> D3["Days 3-4 (Dec 24-25): v1.0.4 Patch 4 ship"]
    D3 --> D5["Days 5-9 (Dec 26-30): v1.0.5 Patch 5 + 24h soak + HARD ALL STOP"]
    D5 --> D10["Day 10 (Dec 31): v1.1.0 V1 Format Votes & DAG Freeze"]
    D10 --> D11["Days 11-13 (Jan 1-3): #10765 + #10806 + #10813 Build Waves"]
    D11 --> D14["Day 14 (Jan 4): Integration Rollup, MemTrapBench & Benchmarks"]
    D14 --> D15["Day 15 (Jan 5): Full Code/Sec Review, 3-Node Dogfood & 5 Standards"]
    D15 --> D16["Day 16 (Jan 6): v1.1.0 Signed Release + 7 Channels + Pages"]
```

---

## 3. Day-by-Day Execution Plan (3-Node Fleet + Cloud Sandboxes)

### Phase A — Finish `v1.0.x` Patch Series (Days 1–9 · `2026-12-22` → `2026-12-30`)

| Days | Milestone | `f2` (Conductor + Swarm) | `b29` (Local Neon) | `f1` (macOS arm64) | Cloud Ultra Sandboxes | Exit Gate |
| --- | --- | --- | --- | --- | --- | --- |
| **Day 1** *(Dec 22)* | **Rollup 6 + Phase 3C Stage A** | Merge PR `#10782` (`bb95a0b02`); ship **Rollup 6** (`#10801`–`#10803`, `PR-A11`, `precut-a2a-18refs`); run 13-crate split Stage A (`publish = false`, `coverage/thresholds.toml` 180-key remap with **0 lowered floors**) | Finish `sec-tests-batch2` (clear `ai-memory-security` to `0` test cycles) + `#3578` hold prep | Finish `PR-A12` (`156` non-sec test refs) + `crates/workspace-hack` (`cargo hakari`) | Coverage headroom tests if any split module dips near `90%` | All 13 crates acyclic under Stage A; `90%+` global & per-module |
| **Day 2** *(Dec 23)* | **`v1.0.3` (Patch 3) Release** | CodeGraph Deep Audit `#1` (`#10759`), 4-pillar gate, bare-metal perf (`PG 19`/`AGE 1.7.0`/`pgvector 1.0.0`), `43/43` checks, signed `#9941` Commit B, signed tag + 7 channels + Pages | Dual Neon High audit verification + `tmp_retain.rs` Stage-B prep note | macOS bare-metal V&V + ARM64 smoke | Idle / doc & bench helper scripts | **5 Standards + AI NHI Existence-Bet Certification** |
| **Days 3–4** *(Dec 24–25)* | **`v1.0.4` (Patch 4) Release** | Hardening/perf wave, optional read-only `#10806` Pillar 4 slice (zero new tables!), 100-agent soak, signed `#9941` Commit B, signed tag + 7 channels | Dual Neon High reviews + `w10` posture audit (`#4404`) | macOS arm64 soak leg + SDK checks | Test-only & doc polish | **5 Standards + AI NHI Existence-Bet Certification + 100-agent soak** |
| **Days 5–9** *(Dec 26–30)* | **`v1.0.5` (Patch 5) — *Whole Nine Yards*** | Full 13-crate Code & Security review, 3-node (`f2`/`b29`/`f1`) dogfooding (MCP + Enterprise Fed + Batman Mode, every tool/feature), DO cloud V&V, full benchmark suite (`PG 19`/`AGE 1.7.0`/`pgvector 1.0.0`, SQLite, HNSW, batch, KG, curator, Batman, 100-agent, LongMemEval/DolphinBench), **`≥24h` live soak**, fix-all + re-verify, `#9941` Commit B, 7 channels + Pages, close `#10749`/`#10759`/`#10424` | Full 13-crate Security review + bare-metal Linux soak participant | Bare-metal macOS V&V + soak participant | Parallel fix-drafts for any audit findings | **5 Standards + AI NHI Existence-Bet Certification → *HARD ALL STOP*** |

---

### Phase B — `v1.1.0` Full-Spectrum Build & Release (Days 10–16 · `2026-12-31` → `2027-01-06`)

*(Gated on operator authorization after `v1.0.5` closes!)*

| Days | Workstream | Deliverables (Mapped to `#10765`, `#10806`, `docs/ROADMAP-v110.md`) | Primary Owners | Key Acceptance Test |
| --- | --- | --- | --- | --- |
| **Day 10** *(Dec 31)* | **Architecture & V1 Format Freeze** | Run **3-agent V1 Crossroads Votes** for every irreversible persisted/wire format before coding: **(1)** Dual-representation latent record + multi-encoder manifest (`#10765` P1), **(2)** World-model/trajectory/causal edge schema (`#10765` P2), **(3)** Binary wire framing (`#10765` P3 — Arrow Flight for bulk tensors/latents), **(4)** Signed skill outcome-evidence carrier + `VerifierKind` (`D7`/`D10`, `#10806` P1), **(5)** Immutable `(jurisdiction, data_class, retention_class)` + dual-signed `D11` cross-org agreement + `D12` crypto-erase receipt (`#10765` §9), **(6)** Native A2A v1.0 (`#10813`): `A2aEnvelopeV1`, `a2aproject/a2a-rs` crate adoption (`a2a-lf >=0.4.4`, `a2a-server-lf`, `a2a-client-lf`, `a2a-pb`, `a2a-grpc`; MSRV 1.98 + `#2635` ledger), 4 `AgentExtension` URIs, RFC 8785 JCS + RFC 7515/7797 JWS Agent Card, durable `seq` cursor DDL. Freeze SQLite + PG additive migration numbers (`v110+`). | `f2` conductor + `b29` + `f1` | Signed vote records + zero breaking `v1.0.x` downgrade/upgrade checks |
| **Days 11–12** *(Jan 1–2)* | **Track 1: Latent & World-Model Core (`#10765` P1–P2)** | Lift `SUPPORTED_EMBEDDING_DIMS` hard cap (`384`/`768` → pluggable multi-encoder latent tier + optional `#6089` EmbeddingGemma 2 adapter); dual-representation records (text + latent tensor ref + encoder provenance); first-class trajectory/episode/causal-edge primitives with bi-temporal bounds (SQLite + PG parity). | `f2` (`store-sqlite` + `store-postgres` + `ml`) ∥ `cloud` (test fixtures) | Round-trip backup/restore + multi-encoder recall + zero cross-encoder silent mixing |
| **Days 11–12** *(Jan 1–2)* | **Track 2: Binary Transport & Applicability (`#10765` P3 + `w1`/`w2`)** | Machine-speed binary wire transport alongside MCP/HTTP (versioned framing, mTLS + Ed25519 envelope parity, zero auth bypass); `w1` opt-in recall applicability advisory meta block; `w2` compact TOON metadata projections. | `f1` (`http` + `ffi` + `a2a` + SDKs) | Wire latency/throughput benchmark vs JSON/MCP + `mTLS` negative auth suite |
| **Days 12–13** *(Jan 2–3)* | **Track 3: Evolutionary Loop & Metacognition (`#10806` P1–P5)** | **(1)** Signed task-outcome evidence carrier + outcome-delta promotion/auto-rollback gate on `memory_skill_promote_from_reflection` (SQLite + PG); **(2)** Automated `consumed`/`folded` (`#10803`) + `confidence_shadow_observations` → `memory_calibrate_confidence` & ranking feedback loop (`#1953` purity intact!); **(3)** Model-generation tagging + cross-gen swap continuity harness; **(4)** Read-only autobiographical self-model surface (MCP + CLI + HTTP); **(5)** Constitutional non-escalation ratchets (prove NO loop can touch `operator_signed` rules, `reflection_depth` caps, `#10040`, or `APPEND_ONLY=1`). | `b29` (`engine` + `security` + `mcp`) ∥ `cloud` (mutant tests & benchmarks) | Red-on-mutant / green-on-tip proofs for auto-rollback, `#1953` purity, & constitutional boundary |
| **Days 12–13** *(Jan 2–3)* | **Track 4: Cold-Water Boundary — Anti-Echo & Sovereign Export (`#10765` §9)** | **(1)** Enforce `model_attestations` (`#1870`) + fail-closed `VerifierKind` (`0x01`–`0x04`) in `D7`/`D10` signed preimages; **(2)** Collapse same-`model_family` / same-`verifier_pubkey` votes to effective quorum count `1` & drop full `1.0` weight on missing `model_family` (`AI_MEMORY_QUORUM_REQUIRE_NON_ECHO=1`); **(3)** Immutable `(jurisdiction, data_class, retention_class)` (`#3015`/`#10040`, fail-closed `LOCAL-ONLY`/`restricted`); **(4)** Shared pre-serialization `sovereign_export_allowed` across **E1** `/sync/*`, **E2** Latent A2A (`D6`) & standard A2A, **E3** Flight `do_get`/`do_exchange` + PG `FORCE RLS`, **E4** S3/Lance (`#8223`); **(5)** Dual-signed `D11` cross-org agreements + `D12` crypto-erase propagation receipts extending `#2446` `erasure_outbox.rs`. | `f2` (`corroboration` + `federation` + `store-postgres`) ∥ `b29` (`security`) | `M-13` & `M-14` registered in `scripts/check-cert-removal-proof.sh` (RED on mutant, GREEN on tip) |
| **Days 12–13** *(Jan 2–3)* | **Track 5: Native Bidirectional Google/LF A2A v1.0 (`#10813`)** | **(1)** Unified `A2aEnvelopeV1` + commit-to-push bus (`tokio::sync::broadcast` + PG `LISTEN/NOTIFY` + durable monotonic `seq` / `Last-Event-ID`); **(2)** All 3 official A2A `v1.0.1` bindings (`GRPC` `a2a-grpc` w/ mTLS + `tenant`, `JSONRPC` w/ streaming + `#8203` push configs + `GetExtendedAgentCard`, `HTTP+JSON` REST); **(3)** 4 namespaced `AgentExtension` URIs (`attested-envelope`, `delivery-routing`, `sovereign-export`, `corroboration`), keeping core `TaskState` pure A2A v1.0; **(4)** Public leak-free signed Agent Card (RFC 8785 JCS + RFC 7515/7797 detached JWS EdDSA, `#10792`) & verified `#9345` recipient routing; **(5)** Native Rust `ai-memory a2a {send,watch,reply,ack,inbox,thread,card,status,tasks}` (SQLite + PG + remote HTTP/mTLS, stdin/file-first, Tier 1 UDS `<1 ms` fast path) + Rust/TS/Python SDK parity; **(6)** Close A2A hygiene bugs (`#10785`–`#10793`, `#10797`, `#10798`, `#10800`, `#8681`, `#8682`, `#9457`); **(7)** Ship `docs/a2a/` + Pages + CI coverage gate (`#10784`) and **retire all 8+ Python/shell polling & sending scripts**. | `f1` (`a2a` + `http` + `sdk`) ∥ `f2` (`cli` + `federation`) ∥ `b29` (`security` + conformance) | Upstream A2A v1.0 conformance suite GREEN across all 3 bindings; 0 Python polling scripts in live path |
| **Day 14** *(Jan 4)* | **Integration Rollup, Proof & Strategy Truth (`#10765` P4–P5 + `#10813` + `w5`/`w10`)** | Merge Tracks 1–5; run **`w5` MemTrapBench** harness (per-trap-class numbers), **cross-generation model-swap benchmark**, **binary-vs-JSON latency bench**, **Tier 1/2/3 A2A p50/p95/p99 send-to-wake latency benchmarks** (`#10813`), **upstream A2A v1.0 conformance suite**, **`w10` enterprise-fed hardening proof** (`#4404`), **`M-13` & `M-14` mutant proofs** (anti-echo + `E1`–`E4` + `D11`/`D12`), and update `docs/strategy/moonshot-synthesis.md` §3.6 + Pages with **only measured, reproduced numbers** (`w7` no-overclaim rule). | All 3 nodes + cloud | Full CI matrix + Coverage `≥90%` (`0` lowered floors) + `43/43` checks |
| **Day 15** *(Jan 5)* | **Full-Spectrum V&V, Dogfooding & 5 Standards** | Dual Neon High Code + Security review across all changed crates; 3-node (`f2`/`b29`/`f1`) live dogfooding (incl. Antigravity + Claude + Codex + Grok multi-bot attested scenario over **pure native `ai-memory a2a` with zero Python polling scripts** + binary wire + skill evolution + model swap + cross-org `E2`/`D11`/`D12`); SQLite + PG migration/restore round-trip; fix-all + re-verify; `≥12h` targeted soak on new A2A streams, binary transport & feedback loop. | `f2`, `b29`, `f1` | **All 5 Standards + AI NHI Existence-Bet Certification** (zero waived findings) |
| **Day 16** *(Jan 6)* | **`v1.1.0` Signed Release** | Signed `#9941` Commit B, signed `v1.1.0` tag, publish all 7 channels (incl. Stage-B crates.io if `tmp_retain.rs` moved cleanly to `ai-memory-core`!), refresh GitHub Pages + dashboards (`test.agenticmem.co`, `checklist.agenticmem.co`), close `#10765`, `#10806` & `#10813`, retire all 8+ Python/shell A2A scripts, open `v1.1.1` / `v1.2.0` tracker for remaining `#10357` backlog items. | `f2` conductor | Live channel verification + clean Pages build + post-release smoke |

---

## 4. Non-Negotiable Engineering & Release Invariants (Every Single Day)

1. **5 Standards + AI NHI Existence-Bet Certification** mandatory on `v1.0.3`, `v1.0.4`, `v1.0.5`, and `v1.1.0` (zero waived findings).
2. **Standing Rule 2 (`agent-skills#622`):** **Zero code line coverage threshold reductions** (`min_line_coverage = 90.0`, zero sub-90 floors, zero weakened `coverage/*`, zero `#[rustfmt::skip]`).
3. **Security & Signing:** `SIG=G` SSH commits (`NON_G=0`), Dual Neon High review (`LAND 0H/0M`), fail-closed `#10040` attestation, `#1953` recall purity, zero `--admin`, zero `/tmp` or `tmpfs`, never cancel `CodeQL`/`Pages`.
4. **Stage-B Crates.io Prerequisite (before `v1.1.0` publish):** move `crates/ai-memory-test-support/src/tmp_retain.rs` (`235L`, `tempfile` + `libc`) into the planned L0 `ai-memory-core` crate (`tmp_retain` module) so `ai-memory-test-support` stays 100% `[dev-dependencies]`.
5. **Host Resource Guard:** `f2` `/` `>100G`, `/mnt/t9` `>60G`, `/srv/aimem/vol` `>1G`, RAM `>12G` avail, `wait_load_below.py 28` + `cargo-slot.py`, delete Cargo targets immediately on push/`LAND`.

---

## 5. Key Risks & Mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| **`f2` self-hosted CI queue contention** | Adds 1–2h per rollup wave | Batch cleanly into large rollups (proven on Rollups 4 & 5); offload parallel drafts/tests to `f1` + Ultra cloud sandboxes. |
| **V1 format churn in `#10765` / `#10806`** | Rework across SQLite + PG + SDKs | Mandatory **Day 10** 3-agent Crossroads Votes *before* writing code. |
| **`#10357` 501-issue scope creep** | Blows the 16-day target | Explicitly lock `v1.1.0` to `#10765` + `#10806` + `docs/ROADMAP-v110.md` P1s; carry non-blocking backlog cleanly to `v1.1.1+` / `v1.2.x`. |
| **Binary transport security drift** | Auth/attestation bypass risk | Reuse exact mTLS + Ed25519 + `#10040` funnel with negative auth & cross-backend parity tests on Day 12. |
| **Same-family echo / unverified `model_family` claims** | Synthetic consensus / silent drift | Close all 5 verified gaps (`#10765` §9.1): `VerifierKind`, `model_attestations` enforcement, `(model_family, verifier_pubkey)` collapse to `1`, zero full `1.0` on missing `model_family`, `M-13`. |
| **Cross-org data leak / silent delete divergence** | Jurisdiction / GDPR breach | Single `sovereign_export_allowed` gate on `E1`–`E4`, dual-signed `D11`, `D12` receipts in `#2446` `erasure_outbox.rs`, `M-14`. |

---

## 6. Strict Substrate Boundary & Anti-Echo Baseline (`#10765` §9)

`ai-memory` maintains a **strict boundary between the memory substrate and external AI/agent runtimes**:

- **Substrate owns:** persistent memory, cryptographic identity & provenance (`#10040`, `#3015`), append-only signed audit history (`signed_events`), versioned skill records & outcome evidence, deterministic corroboration/anti-echo rules, sovereign export & erasure gates, and constitutional non-escalation ratchets.
- **External models / agents own:** weights, inference, planning, tool calls, reflections, and queries over attested MCP / HTTP / Flight interfaces — never authority over substrate invariants.

### Verified Current Baseline vs. `v1.1.0` Closure

| Capability | Already Live (`v1.0.2` / `main`) | Gap Closed in `v1.1.0` GA (Track 4) |
| --- | --- | --- |
| **Corroboration state machine** (`#10646`, `src/corroboration/`) | `Asserted -> Corroborated -> Established`; rejects self/duplicate writers; `distinct_model_families >= 2` required for `Established`; `same_model_family_discount = 0.5` | Compiled default `require_corroboration = 0` & `cap_non_operator_writes = false`; same-family discount `0.5` still accrues weight for `Corroborated`; missing `model_family` gets full `1.0` (`crates/ai-memory-store-sqlite/src/corroboration/scoring.rs`) |
| **Backend LLM model attestation** (`#1870`, `src/storage/model_attest.rs`) | `record_loader_observed` (TOFU, substrate-invoked only) + `enroll_operator_signed` + `family_is_attested` | Enforce attestation inside `corroboration`, `quorum_attestations`, and `skill_promotion`; bind `VerifierKind` (`0x01`–`0x04`) into `D7`/`D10` signed preimages |
| **Signed approval quorum** (`#1957`, `src/approvals/signed_quorum.rs`) | Distinct valid enrolled signer pubkeys (duplicate sigs collapse to `1`) | Extend `(canonical_model_family, verifier_pubkey)` folding across multi-agent `quorum_attestations` & `skill_promotion` (`AI_MEMORY_QUORUM_REQUIRE_NON_ECHO=1`, `M-13`) |
| **Federated erasure** (`#2446`, `src/federation/erasure_outbox.rs`) | Durable outbox drains MCP/CLI deletes into federation mesh | Add immutable `(jurisdiction, data_class, retention_class)`, `sovereign_export_allowed` across `E1`–`E4`, dual-signed `D11`, and peer-signed `D12` deletion receipts (`M-14`) |

---

## 7. Native Bidirectional Google / LF A2A v1.0 Matrix (`#10813`)

**Zero Python/shell scripts remain in the communication medium or methodology** once `v1.1.0` GA ships (external Python/shell is strictly limited to optional OS/terminal UI injection hooks triggered via `ai-memory a2a watch --exec`).

- **Protocol & Official Crate Workspace (`a2aproject/A2A` stable `v1.0.1`, watching `v1.1.0-rc`; `a2aproject/a2a-rs`):**
  - Bump `a2a-lf` `=0.4.2 → >=0.4.4`; evaluate/adopt `a2a-server-lf` (`0.6.1`), `a2a-client-lf` (`0.3.1`), `a2a-pb` (`0.4.1`), and `a2a-grpc` (`0.4.1`) at Day 10 (MSRV 1.98, `cargo-deny`, `#2635` build-script ledger).
- **3-Tier Event-Driven Push Plane (target latencies pending Day 14 p50/p95/p99 benchmarks):**
  - **Tier 1 (same-host, `< 1 ms`):** Daemon-integrated Unix domain socket binary framing (Windows named-pipe fallback) for local `ai-memory a2a watch`.
  - **Tier 2 (cross-node / enterprise federation, `~1–15 ms + RTT`):** Persistent HTTP/2 **`a2a-grpc` (`A2AService`)** bidirectional stream with mTLS + native `tenant` scoping.
  - **Tier 3 (universal interop, `~5–30 ms`):** Standard A2A v1.0 **`JSONRPC` + `HTTP+JSON` (REST) + SSE** (`SendStreamingMessage`, `SubscribeToTask`, `Last-Event-ID` cursor replay) + MCP push notifications where clients support them.
- **Strict Core Conformance + 4 `AgentExtension`s:** Core `TaskState` stays pure A2A v1.0 (`SUBMITTED`..`AUTH_REQUIRED`); custom attributes ride in `Message.metadata` / `Task.metadata` under `urn:agenticmem:a2a:ext:{attested-envelope,delivery-routing,sovereign-export,corroboration}:v1`; Agent Card (`GET /.well-known/agent-card.json`, public & leak-free `#10792`) carries **RFC 8785 JCS + RFC 7515 / 7797 detached JWS (EdDSA)**.
- **Retired Scripts (Deleted Once Native `ai-memory a2a` Parity Passes):** `a2a_inbox_watcher.py`, `a2a_inbox_poll_once.py`, `inbox-read.py`, `inbox-read-zsg.py`, `a2a_lane.py`, `a2a-notify-zsg.py`, `a2a-deliver-jev.py`, `a2a-deliver-since.sh` (`#10804`). See [`docs/a2a/legacy-script-retirement.md`](a2a/legacy-script-retirement.md).
- **Open Issues Closed in Track 5:** `#9345`, `#9457`, `#8681`, `#8682`, `#10784` (docs + CI coverage gate), `#10785`–`#10793`, `#10795` (superseded by native `ai-memory a2a watch`), `#10797`, `#10798`, `#10800`, `#10804`.
