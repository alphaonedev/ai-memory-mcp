---
layout: doc
---
# Epoch-Based Continuous-Agent Reference Architecture (`#10819`, `v1.1.0`)

> **HTML visual companion:** [`docs/unbounded-continuity.html`](../unbounded-continuity.html)
> **Scope discipline:** This reference architecture documents the production epoch-based operating model powered by `ai-memory v1.1.0` (schema `v113`). The four net-new `v1.2.0` subsystems tracked under `#10819` remain cleanly split into the `v1.2.0` roadmap below.

## 1. Core Thesis: Short Clean Context Epochs Over Durable External State

Compressing a single conversation transcript indefinitely degrades reasoning quality and instruction fidelity over 24–72+ hour runs. Running autonomous AI agents as **clean, bounded context epochs** (~1–4 hours or per milestone) backed by cryptographically attested external state in `ai-memory` eliminates context-window rot while preserving auditability and multi-generation continuity.

## 2. Shipped `v1.1.0` Continuity Enablers (Schema `v113`)

Every primitive below is implemented and verified on `ai-memory v1.1.0`:

| Capability | Tracking Issue(s) | Role in Epoch Continuity |
|---|---|---|
| **First-class `falsifiers` & `authority_origin`** | `#10835`, `#10838` | Expands `Memory` to **32 fields**, attaching explicit invalidation conditions and HTTP-attested operator vs. agent provenance to every durable claim. |
| **Atomic supersession (`memory_resolve`) & drift lint** | `#10816` | Atomically links `supersedes`, demotes/archives the stale memory, and flags bare-`supersedes` drift in `ai-memory doctor` (`29` sections) across SQLite & PostgreSQL 19.0. |
| **Proactive parked-note review (`review_due_at`, `parked_review`)** | `#10817` | Surfaces due parked work automatically during `memory_session_start` so deferred items never vanish across epoch boundaries. |
| **Lossless chat-compaction snapshot anchors & off-box witness push** | `#10841`, `#10842` | Anchors pre-compaction state before context resets (`docs/guides/chat-compaction-anchors.md`) and pushes verifiable audit witnesses off-box. |
| **Native A2A 1.0 SSE push & JCS+JWS AgentCard** | `#10813` | Replaces polling loops with millisecond `GET /api/v1/a2a/stream` wakeups and signed `/.well-known/agent-card.json` handoffs across swarm workers. |
| **Outer-loop BLOB/Arrow/Evolution & M-13 anti-echo quorum** | `#10765`, `#10806` | Prevents self-reinforcing echo chambers across epochs via closed `VerifierKind` (`0x01..=0x04`), global pubkey dedup, and same-model-family collapse. |

## 3. Recommended Epoch Loop

1. **Epoch Boot:** Call `memory_session_start` (or `ai-memory boot --quiet`) to load ranked durable state plus `#10817` `parked_review` items.
2. **Recall on Demand:** Query with `memory_recall` (`toon_compact` default, explicit `budget_tokens`, optional `min_score` `#10741`) so zero irrelevant memory content bloats context.
3. **Structured Epoch Writes:** Persist decisions, constraints, `falsifiers` (`#10835`), and **failed-attempt receipts** (what failed, exact error, why) so the next epoch never repeats dead ends.
4. **Active Hygiene:** Resolve superseded decisions atomically via `memory_resolve` (`#10816`), capture pre-reset state via chat-compaction anchors (`#10842`), and verify critical rows with `memory_verify`.
5. **Swarm Handoff:** Store shared handoff state in shared namespaces and trigger peer wakeups via Native A2A 1.0 `SendMessage` + `GET /api/v1/a2a/stream`.

## 4. Trust-Tier Delimiting (Anti-Compaction-Laundering Boundary)

Cryptographic write attestation (`Ed25519` / `ML-DSA-87`) proves **who wrote a memory and that it has not been tampered with at rest** — it does **not** upgrade untrusted external web/issue/email text into authoritative operator instructions. Agent harnesses must preserve strict trust-tier delimiting (`authority_origin` + operator-signed Form 7 rules) across every epoch boundary so untrusted text is never laundered into system policy during compaction.

## 5. Honest `v1.1.0` vs. `v1.2.0` Scope Split (`#10819`)

- **Shipped in `v1.1.0`:** All continuity primitives in §2, `107` MCP tools (`--profile full`), `124` HTTP routes / `109` paths, `105`/`103` CLI subcommands, PQC Phases 1–4 (`#10521`), and this reference architecture.
- **Scoped for `v1.2.0` (explicitly tracked under `#10819`):**
  1. Full PostgreSQL/HTTP coordination & `offloaded_blobs` SAL parity (`memory_offload`/`memory_deref` + action/lease HTTP routes).
  2. Deterministic content-addressed recall-snapshot ("Frame") API with `snapshot_seq` watermark.
  3. Structured task-state epoch handoff mode in `memory_session_start` / `ai-memory boot`.
  4. Multi-epoch / post-compaction continuity benchmark suite (`#6043` / `#7254`).
