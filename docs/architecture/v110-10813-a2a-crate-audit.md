# v1.1.0 Epic #10813 — Native-Rust Google/LF A2A v1.0.1 Crate Audit & Crossroads Vote Brief

> **Status:** Spec / Crossroads Vote brief (docs-only — zero Rust or `Cargo.lock` changes in this branch).
> **Base:** `cloud/v103-p3c-wave6b-http` (`f5a76177c8151a67aaec47e34d736eaf9eb1d667`).
> **Audit date:** 2026-12-22.
> **Claims discipline:** All latency figures below are **design targets**, not measured results. Real p50/p95/p99 numbers require the Day 14 benchmark gate (`docs/v1.0.0/perfect-endpoint-assessment/waves/w7-a3-claims-discipline.md`).
> **Related:** Issue `#10813`, `docs/ROADMAP-v1.1.0-16DAY.md` §7, `docs/a2a/v1.1.0-architecture.html`.

---

## Executive Summary

1. **Immediate safe bump (`a2a-lf`):** `a2a-lf` `=0.4.2` → `=0.4.4` is a **zero-new-dependency, zero-`unsafe`, drop-in bump** (`edition = "2024"`, `rust-version = "1.85"`, `Apache-2.0`, `build = false`, all transitive deps already in `Cargo.lock`). It delivers deterministic Agent Card map serialization (`#361`/`#566`), required-extension refusal (`#495`), UTC `Z` timestamps (`#500`), and gRPC error detail preservation (`#508`/`#515`).
2. **Do NOT blindly pull `a2a-server-lf`, `a2a-client-lf`, `a2a-pb`, or `a2a-grpc` into root:** All four introduce **duplicate major versions and supply-chain deltas** against our current `Cargo.lock`:
   - `reqwest ^0.13` (vs. our `0.12.28`) **with `system-proxy` enabled unconditionally** — conflicts with our `#4193` SSRF/proxy-redirect posture if used for untrusted egress.
   - `axum-server ^0.9` (vs. our `0.8.0`, optional on `a2a-server-lf` TLS features).
   - `a2a-pb 0.4.1` has a `build.rs` containing **1 `unsafe` block** (`build.rs:104`, `std::env::set_var("PROTOC", protoc_path)`) and pulls `protoc-bin-vendored ^3` + `tonic 0.14` + `prost 0.14` + `pbjson 0.9` (all new in `Cargo.lock`, requiring `#2635` build-script vetting ledger review against `supply-chain/build-script-vetting.json`, currently `packages = 91`, `inventoried_ceiling = 88`).
   - `a2a-grpc 0.4.1` unconditionally depends on both `a2a-client-lf` and `a2a-server-lf`, so adopting `a2a-grpc` drags in `reqwest ^0.13` (`system-proxy`) and `a2a-pb` (`build.rs` + `protoc-bin-vendored`) even with `default-features = false`.
3. **Recommended path (Crossroads Vote CV-1 Option B):** Bump `a2a-lf = "=0.4.4"` in `crates/ai-memory-a2a` immediately; keep dispatch, auth, TLS, SSRF egress (`#8203`/`#4193`), and storage first-party behind a thin `A2aTransportAdapter` trait. Isolate Tier 2 `GRPC` (`A2AService`) in a dedicated optional workspace crate (`crates/ai-memory-a2a-grpc`, gated behind a non-default feature) after upgrading workspace `reqwest` → `0.13` / `axum-server` → `0.9` (or compiling `a2a.proto` directly with pinned `tonic 0.14` + `prost 0.14` and a vetted `build.rs`).

---

## (a) Live `crates.io` Compatibility Audit & Dependency Delta

Queried live from `https://crates.io/api/v1/crates/<name>` and scanned each published tarball in memory on `2026-12-22` (zero `/tmp` writes).

### 1. Crate Metadata Matrix

| Crate | Latest Stable | Yanked | Edition | MSRV (≤ 1.98?) | License | `.rs` Files | `build.rs` | `unsafe` Hits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `a2a-lf` | **`0.4.4`** | No | `2024` | `1.85` (PASS) | `Apache-2.0` | 8 | No | **0** |
| `a2a-server-lf` | **`0.6.1`** | No | `2024` | `1.85` (PASS) | `Apache-2.0` | 18 | No | **0** |
| `a2a-client-lf` | **`0.3.1`** | No | `2024` | `1.85` (PASS) | `Apache-2.0` | 12 | No | **0** |
| `a2a-pb` | **`0.4.1`** | No | `2024` | `1.85` (PASS) | `Apache-2.0` | 7 | **Yes** | **1** (`build.rs:104`) |
| `a2a-grpc` | **`0.4.1`** | No | `2024` | `1.85` (PASS) | `Apache-2.0` | 5 | No | **0** |

*Note on `forbid(unsafe_code)`:* None of the 5 crates declare `#![forbid(unsafe_code)]`, though 4 of the 5 have zero `unsafe` blocks. The single hit in `a2a-pb-0.4.1/build.rs:104` calls `unsafe { std::env::set_var("PROTOC", protoc_path); }` only when `PROTOC` is unset in the build environment (compile-time only, not runtime).

*Upstream protocol spec:* `a2aproject/A2A` latest stable is **`v1.0.1`** (`2026-05-28`); `v1.1.0-rc` is pre-release only — stay pinned to `v1.0.x` unless `v1.1.0` reaches GA before the Day 10 freeze.

### 2. Dependency Alignment vs. Workspace `Cargo.lock`

| Dependency | Required by A2A-LF Crates | Workspace `Cargo.lock` | Status |
| --- | --- | --- | --- |
| `a2a-lf` | `^0.4.4` | `0.4.2` | **Upgrade** (drop-in) |
| `base64` | `^0.23` (`a2a-lf`) | `0.13.1`, `0.22.1`, `0.23.1` | Aligned (`0.23.1` already present) |
| `chrono` | `^0.4` (`serde`) | `0.4.44` | Aligned |
| `serde` / `serde_json` | `^1` | `1.0.228` / `1.0.157` | Aligned |
| `thiserror` | `^2` (`a2a-lf`) | `1.0.69`, `2.0.18` | Aligned (`2.0.18` already present) |
| `uuid` | `^1` (`v7`) | `1.23.1` | Aligned |
| `axum` | `^0.8` (`macros`, `a2a-server-lf`) | `0.8.9` | Aligned |
| `hyper` / `http` / `tower` | `^1` / `^1` / `^0.5` | `1.9.0` / `1.4.0` / `0.5.3` | Aligned |
| `tokio` / `tokio-stream` | `^1` (`full`) / `^0.1` | `1.53.3` / `0.1.18` | Aligned |
| `futures` / `bytes` / `tracing` | `^0.3` / `^1` / `^0.1` | `0.3.32` / `1.11.1` / `0.1.44` | Aligned |
| `percent-encoding` / `async-trait` / `pin-project-lite` | `^2` / `^0.1` / `^0.2` | `2.3.2` / `0.1.89` / `0.2.19` | Aligned |
| `rustls` | `^0.23` (opt) | `0.23.46` | Aligned (check `rustls-no-provider` so `ring` remains single crypto provider) |
| **`reqwest`** | **`^0.13`** (`system-proxy`, `http2`, `stream`, `charset`, `json`, `query`) | **`0.12.28`** | **CONFLICT — duplicate major + `system-proxy` risk (`#4193`)** |
| **`axum-server`** | **`^0.9`** (opt, `a2a-server-lf`) | **`0.8.0`** | **CONFLICT — duplicate major** (avoided if TLS stays on our `axum-server 0.8`) |
| `auto_impl` | `^1` (`a2a-client-lf`) | absent | New small proc-macro dep |
| `tonic` / `tonic-prost` / `tonic-types` | `^0.14` (`a2a-pb`, `a2a-grpc`) | absent | New stack (latest `tonic 0.14.11`, MSRV `1.88`, `MIT`) |
| `tonic-tls` | `^0.7` (opt, `a2a-grpc`) | absent | New dep (latest `0.7.1`, `MIT`, no declared MSRV — verify on `1.98`) |
| `prost` / `prost-types` | `^0.14` (`a2a-pb`, `a2a-grpc`) | absent | New stack (latest `prost 0.14.6`, MSRV `1.85`, `Apache-2.0`) |
| `pbjson` / `pbjson-build` / `pbjson-types` | `^0.9` (`a2a-pb`) | absent | New stack |
| **`protoc-bin-vendored`** | **`^3`** (build dep, `a2a-pb`) | absent | **New build dep — precompiled binary (`MIT`, `#2635` vetting required)** |

*Banned deps check:* None of the 5 crates pull `native-tls` or `openssl` under `rustls-no-provider` / `default-features = false`. Avoid enabling `native-tls`.

### 3. `a2a-lf` `0.4.2` → `0.4.4` Verified Changelog Delta

- `0.4.3` (`2026-11-26`): deterministic Agent Card map serialization (`#361`/`#566`, `BTreeMap`-ordered serializer), gRPC status details in client errors (`#508`), UTC `Z` timestamp formatter (`#500`, new `timestamp` module), required-extension refusal (`#495`).
- `0.4.4` (`2026-12-17`): send `Struct` error details to gRPC clients (`#515`).

### 4. Current Workspace Footprint (Baseline Before Epic `#10813`)

- `crates/ai-memory-a2a/` (`#![forbid(unsafe_code)]`, `#![deny(clippy::disallowed_methods)]`): `error.rs`, `lib.rs`, `public_url.rs`, `rpc.rs`, `task_dto.rs`, `tests.rs`, `wire.rs` (single `::a2a` re-export seam). Pins `a2a-lf = "=0.4.2"`.
- `crates/ai-memory-http/src/a2a.rs` + `crates/ai-memory-http/src/a2a/store_ops.rs`: Serves `GET /.well-known/agent-card.json` and `POST /api/v1/a2a` with `SendMessage`, `GetTask`, `ListTasks`, `CancelTask` only. Streaming/subscribe (`-32004`), extended card (`-32004`), and push notification config methods (`-32003`) currently return unsupported errors.
- Persistence: `a2a_tasks` table (`migrations/sqlite/0085_v101_a2a_tasks.sql`, `migrations/postgres/0058_v101_a2a_tasks.sql`) with backend adapters at `crates/ai-memory-store-sqlite/src/storage/a2a_tasks.rs` and `crates/ai-memory-store-postgres/src/postgres/a2a_tasks.rs`.
- Existing wake plane in `crates/ai-memory-engine/src/`:
  - `inbox_wake.rs`: `INBOX_WAKE_BROADCAST_CAPACITY = 1024`, content-free frames.
  - `wake_hub/limits.rs`: wire magic `AWH1`, version `1`, `FRAME_HEADER_BYTES = 24`, `MAX_WAKE_META_BYTES = 256`, `MAX_PAYLOAD_BYTES = 1_536`, `DEFAULT_RECIPIENT_QUEUE_FRAMES = 256`, `DEFAULT_RECIPIENT_QUEUE_BYTES = 64 KiB`, `DEFAULT_GLOBAL_EGRESS_BYTES = 32 MiB`, `DEFAULT_MAX_CONNECTIONS = 256`, `ROUTING_SHARDS = 16`, `DEFAULT_RATE_TOKENS_PER_SEC = 500`, `DEFAULT_RATE_BURST = 2_000`.
  - `wake_client/mod.rs`: `SIGNAL_QUEUE_DEPTH = 8`, `HEALTHY_SESSION = 30s`, `MAX_REPORTED_MISSED = 65_536`.
  - `wake_sink/`: `in_process` and `uds` forwarder modes bridging `inbox_wake` to `wake_hub`.

### 5. Recommended Adapter / Trait Boundary (Avoids `reqwest 0.13` / `axum-server 0.9` Leak)

Keep `crates/ai-memory-a2a` pure (no HTTP/gRPC/TLS deps, `#![forbid(unsafe_code)]`):

```rust
pub trait A2aTransportAdapter: Send + Sync {
    // Dispatches canonical A2aEnvelopeV1 frames into one push bus;
    // concrete implementations bind UDS (Tier 1), gRPC (Tier 2),
    // or JSON-RPC / HTTP+JSON / SSE (Tier 3).
}
```

- All outbound HTTP/push-notification egress MUST continue through our existing `reqwest 0.12` `#8203` SSRF-guarded / `#4193` no-system-proxy client — never through `a2a-server-lf`'s or `a2a-client-lf`'s `reqwest 0.13` `system-proxy` client.
- If `a2a-pb` / `a2a-grpc` are enabled behind a feature flag, gate them in an isolated crate (`crates/ai-memory-a2a-grpc`) so default SQLite builds stay fast, minimal, and free of `protoc-bin-vendored`.

---

## (b) Three-Tier Millisecond Push Plane Architecture

One internal Rust commit-to-push bus (`A2aEnvelopeV1` + durable monotonic `seq` + `tokio::sync::broadcast` + PostgreSQL `LISTEN/NOTIFY`) backs every binding with **zero polling loops** and **zero message loss across reconnect/lag** (`Last-Event-ID` / `since_seq` replay before resuming live push).

```mermaid
flowchart LR
    Commit["Storage Commit (SQLite WAL / PG TX)<br/>a2a_tasks + inbox row + monotonic seq"]
    Bus["Unified Push Bus<br/>A2aEnvelopeV1 + tokio::sync::broadcast<br/>+ PG LISTEN/NOTIFY (multi-replica)"]
    Gates["Fail-Closed Gates<br/>Ed25519 sender sig (#9345/#10040)<br/>Gate E2 + D11 + D12 + M-13/M-14"]
    T1["Tier 1 — Same-Host<br/>UDS / AWH1 binary frame<br/>(Windows named pipe fallback)<br/>Design target: < 1 ms"]
    T2["Tier 2 — LAN / Enterprise Fed<br/>mTLS HTTP/2 gRPC A2AService<br/>or SSE + native tenant scoping<br/>Design target: < 5 ms (+ RTT)"]
    T3["Tier 3 — WAN / Universal Interop<br/>A2A v1.0.1 JSONRPC + HTTP+JSON<br/>SendStreamingMessage / SubscribeToTask<br/>Design target: < 50 ms (+ RTT)"]

    Commit --> Gates --> Bus
    Bus --> T1
    Bus --> T2
    Bus --> T3
```

| Tier | Scope | Transport | Target Latency *(unmeasured — Day 14 gate)* | Content on Wire | Security Posture |
| --- | --- | --- | --- | --- | --- |
| **Tier 1** | Same-host local agents | Unix domain socket (`AWH1` framing; Windows named-pipe fallback) via daemon-hosted or sidecar `wake-hub` | **`< 1 ms`** | Content-free wake hint (`WakeMeta`, `MAX_WAKE_META_BYTES = 256`); body fetched via owner-bound inbox read | Owner-only `0600` socket, `SO_PEERCRED` / `LOCAL_PEERPID`, Ed25519 delegation (`a2a-hub/join/v1`), never advertised on public Agent Card |
| **Tier 2** | LAN / cluster / enterprise federation | Persistent HTTP/2 mTLS gRPC `A2AService` (`a2a.proto`, optional `crates/ai-memory-a2a-grpc`) + SSE fallback; PG `LISTEN/NOTIFY` replica fan-out | **`< 5 ms` + RTT** (`~1–15 ms` cluster envelope) | Standard A2A v1.0.1 `Task`/`Message` + `AgentExtension` metadata | `sslmode=verify-full`, mTLS + Ed25519 PoP, native `tenant` scoping, Gate `E2` + `D11` cross-org check, `asi-hard` compatible |
| **Tier 3** | WAN / third-party interop | Standard A2A v1.0.1 `JSONRPC` (`POST /api/v1/a2a`) + `HTTP+JSON` REST + resumable SSE (`Last-Event-ID`) + push webhook configs | **`< 50 ms` + RTT** | Standard A2A v1.0.1 `camelCase` JSON (`SCREAMING_SNAKE_CASE` enums) | `A2A-Version: 1.0`, `A2A-Extensions` negotiation, `#8203` SSRF guard + HMAC + DLQ on push webhooks, `#4193` no-system-proxy |

### Strict A2A v1.0.1 Conformance & Extension Layer

- **Standard core schemas only:** Core `TaskState` stays unmodified (`SUBMITTED`, `WORKING`, `COMPLETED`, `FAILED`, `CANCELED`, `INPUT_REQUIRED`, `AUTH_REQUIRED`).
- **Four `AgentExtension` URNs** carried in `Message.metadata` / `Task.metadata` (declared under `capabilities.extensions[]`, negotiated via `A2A-Extensions`; `required: false` by default, `required: true` allowed under `asi-hard` / sovereign policies — enforced by `a2a-lf 0.4.3+` `#495`):
  1. `urn:agenticmem:a2a:ext:attested-envelope:v1` (Ed25519 sender sig, `agent_attested` vs. `claimed`)
  2. `urn:agenticmem:a2a:ext:delivery-routing:v1` (`recipient_agent_id`, `delivered`/`read`/`replied`/`acked`/`replication_pending`, durable `seq` cursor)
  3. `urn:agenticmem:a2a:ext:sovereign-export:v1` (`(jurisdiction, data_class, retention_class)`, Gate `E2`, `D11` agreement id, `D12` erase receipt)
  4. `urn:agenticmem:a2a:ext:corroboration:v1` (`VerifierKind` `0x01`–`0x04`, canonical `model_family`, `M-13` anti-echo folding)
- **Signed Split Agent Card (`#10792`):** Public `GET /.well-known/agent-card.json` (zero tenant/namespace/host leaks) signed with **RFC 8785 JCS + RFC 7515 / RFC 7797 detached JWS (`EdDSA` / Ed25519)** in `signatures[]`; authenticated `GetExtendedAgentCard` carries tenant/fleet skills.
- **Backpressure & Observability:** Bounded per-agent queues, explicit `lagged` synthetic frame (never silent drop), Prometheus/OTel metrics (send-to-wake p50/p95/p99, active streams, `replication_pending`, DLQ depth, signature rejections).

---

## (c) CLI Surface, SDK Parity & Legacy Script Retirement

### 1. Native Rust CLI: `ai-memory a2a ...`

Identical behavior across SQLite, PostgreSQL, and remote HTTPS+mTLS daemons (transparent HTTP/gRPC forwarding, zero `sqlite3` scraping, zero credentials or message bodies on argv):

| Subcommand | Key Flags & Behavior |
| --- | --- |
| `ai-memory a2a send` | `--to <agent>`, `--body-file <path>` / `--stdin` (no argv leak `#10797`), `--thread`, `--reply-to`, `--sign` (Ed25519), `--wait-ack`, `--api-key-file` / env |
| `ai-memory a2a watch` | `--agent <self>`, resumable `Last-Event-ID` / `since_seq` (Tier 1 UDS fast-path when same-host, else Tier 2 gRPC / Tier 3 SSE), backoff reconnect, `--once`, `--format jsonl\|toon`, `--include-body` (caller-scoped), `--exec <argv>` (no shell eval) |
| `ai-memory a2a reply` | `--task <id>` / `--reply-to <msg_id>`, `--body-file` / `--stdin`, `--sign` |
| `ai-memory a2a ack` | `--id <msg_or_seq>` / `--up-to <seq>`, advances durable delivery/read cursor |
| `ai-memory a2a inbox` | `--unread-only` (`#10785`), `--since-seq`, `--limit`, `--format toon\|json` |
| `ai-memory a2a thread` | `--thread <id>`, ordered history + delivery sub-states |
| `ai-memory a2a card` | Fetch & verify peer `/.well-known/agent-card.json` JCS+JWS detached signature (and optional authenticated `GetExtendedAgentCard`) |
| `ai-memory a2a status` | Active transport tier, queue/lag stats, `replication_pending` count, DLQ depth, signature-rejection count |
| `ai-memory a2a tasks` | List / get / cancel A2A tasks (`GetTask`, `ListTasks`, `CancelTask`) |

*Legacy companion fix:* Keep `ai-memory notify` forwarding over HTTP with `--body-file` / `--stdin` (`#10797`) and PostgreSQL parity (`#3730`), deprecating direct-SQLite-only writes.

### 2. SDK Parity Matrix

Current repo state: **`sdk/python/`** and **`sdk/typescript/`** exist; **`sdk/rust/` does not exist yet** (verify creation in CV-6). All three SDKs will expose identical contracts:

- `a2a.send()`, `a2a.reply()`, `a2a.ack()`, `a2a.inbox()`, `a2a.thread()`, `a2a.tasks()`, `a2a.card()`, and `a2a.watch()` (async iterator over resumable stream with cursor persistence, auto-reconnect, `lagged` handling, Ed25519 envelope signing, and mTLS config).
- Shared cross-SDK golden fixtures under `sdk/fixtures/` (extend existing `wake_meta_3578.json`, `write_attestation_vector.json`, `webhook_hmac_vector.json` with `a2a_envelope_v1_vector.json` and `agent_card_jws_vector.json`).

### 3. Legacy Python / Shell A2A Scripts to Retire (All 8 Named in `#10813` + `#10804`)

Once Pillars 1–4 pass SQLite+PG parity and live 3-node dogfooding (`f2`/`b29`/`f1`), retire/delete all 8 external/glue scripts:

1. `a2a_inbox_watcher.py` (direct `sqlite3` polling — replaced by `ai-memory a2a watch`)
2. `a2a_inbox_poll_once.py` (replaced by `ai-memory a2a watch --once`)
3. `inbox-read.py` (replaced by `ai-memory a2a inbox`)
4. `inbox-read-zsg.py` (replaced by `ai-memory a2a inbox` / `thread`)
5. `a2a_lane.py` (replaced by `ai-memory a2a send` / `reply` / `ack`)
6. `a2a-notify-zsg.py` (replaced by `ai-memory a2a send --body-file` / `--stdin`)
7. `a2a-deliver-jev.py` (replaced by `ai-memory a2a watch --exec` / `reply`)
8. `a2a-deliver-since.sh` (`#10804` — replaced by `ai-memory a2a inbox --since-seq` / `watch`)

*Note:* Only `scripts/render-a2a-integration.py` (docs generator) and `scripts/test/test_a2a_integration_3636.py` (integration test, wired into CI per `#9457`) live in-tree today; the 8 operator polling/sending scripts above are external/local harness glue that must be retired as native `ai-memory a2a` replaces them. Narrow any `#10784` Python packaging strictly to optional OS/terminal poke hooks driven by `ai-memory a2a watch --exec`.

---

## (d) Crossroads Vote Options (Irreversible Wire / Persisted Decisions)

| Vote | Decision | Options | Recommendation |
| --- | --- | --- | --- |
| **CV-1** | **`a2aproject/a2a-rs` adoption scope** | **A:** Bump `a2a-lf = "=0.4.4"` only; hand-roll REST/SSE/gRPC bindings from `a2a.proto`. **B:** Bump `a2a-lf = "=0.4.4"` in `crates/ai-memory-a2a`; add isolated optional `crates/ai-memory-a2a-grpc` wrapping `a2a-pb 0.4.1` + `tonic 0.14` (no `reqwest 0.13` `system-proxy`). **C:** Upgrade workspace `reqwest` → `0.13` + `axum-server` → `0.9` and adopt `a2a-server-lf` / `a2a-client-lf` / `a2a-grpc`. | **Option B** (zero `#4193` proxy-redirect regression, minimal build-script blast radius, clean feature gate) |
| **CV-2** | **`A2aEnvelopeV1` & extension strictness** | **A:** `required: false` globally. **B:** `required: false` on general interop endpoints, `required: true` configurable / default-on under `asi-hard` and cross-org sovereign policies (using `a2a-lf 0.4.3+` `#495` refusal). | **Option B** (preserves unmodified third-party A2A client interop while failing closed under `asi-hard`) |
| **CV-3** | **Persisted `a2a_tasks` cursor & delivery sub-state schema (SQLite + PG additive migration)** | **A:** Add nullable columns (`recipient_agent_id`, `delivery_state`, `seq`, `thread_id`, `envelope_sig`, `origin_trust_domain`, `sovereign_tags_json`) directly to `a2a_tasks`. **B:** Sidecar `a2a_delivery_events` append-only table keyed by monotonic `seq` + FK to `a2a_tasks` (exact replay log for `Last-Event-ID`). | **Option B** (append-only replay log avoids mutating history rows, keeps `D12` crypto-erase cleanly scoped to content rows, matches PG `LISTEN/NOTIFY` payload `{seq, task_id}`) |
| **CV-4** | **Agent Card signing & public/extended split (`#10792`)** | **A:** Keep `GET /.well-known/agent-card.json` behind `api_key_auth`. **B:** Public unauthenticated minimal card (zero tenant/namespace/host leaks) signed with **RFC 8785 JCS + RFC 7515/7797 detached JWS (`EdDSA`)** + authenticated `GetExtendedAgentCard`. | **Option B** (matches A2A v1.0.1 discovery + `#10792` leak-free split + existing Ed25519 key infra) |
| **CV-5** | **Proto codegen & `build.rs` supply chain (`#2635`)** | **A:** Pull `a2a-pb 0.4.1` with `protoc-bin-vendored ^3` (requires vetting `a2a-pb/build.rs:104` `unsafe` + `protoc-bin-vendored` precompiled binary in `supply-chain/build-script-vetting.json`). **B:** Check in generated `prost`/`tonic` `.rs` bindings regenerated offline via pinned `protoc` + CI drift check (zero `protoc-bin-vendored` in `Cargo.lock`, zero runtime/build `unsafe`). | **Option B** (strictly smaller supply-chain surface, offline-reproducible, zero new precompiled binary in `build-script-vetting.json`) |
| **CV-6** | **Rust SDK package layout** | **A:** New `sdk/rust/` (`ai-memory-sdk`, `publish = true` later). **B:** Re-export client module from `crates/ai-memory-a2a-client` (workspace-only `publish = false`). | **Option A** (clean parity with `sdk/python` & `sdk/typescript` without pulling daemon internals) |

---

## (e) Test & `>= 90%` Line Coverage Plan (Standing Rule 2)

- **Coverage floors:** Keep `coverage/thresholds.toml` `global.min_line_coverage = 90.0` and **zero lowered floors** on every existing module. Add `>= 90%` module floors for every new production module (`ai-memory-a2a` envelope/JCS/JWS, push bus, gRPC/REST/SSE bindings, `ai-memory a2a` CLI client).
- **Red-first SQLite ↔ PostgreSQL parity tests:**
  - `a2a_envelope_v1_sig_tests`: valid Ed25519 passes (`agent_attested`), missing/forged/stale signature refuses fail-closed (`403`), cross-org missing/expired `D11` refuses, Gate `E2` blocks disallowed egress before serialization, `D12` crypto-erase removes content from task history & replay stream.
  - `a2a_stream_replay_tests`: disconnect/reconnect with `Last-Event-ID` / `since_seq` delivers **zero dropped and zero duplicate** events across both SQLite WAL and PG `LISTEN/NOTIFY` multi-replica fan-out; bounded-buffer overflow emits explicit `lagged` synthetic frame.
  - `a2a_push_config_ssrf_tests`: reuses `#8203` SSRF guard + `#4193` no-system-proxy regression (rejects loopback/link-local/private/redirect/proxy-override targets unless explicitly opted in).
  - `a2a_agent_card_jcs_jws_tests`: deterministic map ordering (`a2a-lf 0.4.3+` `#361`), RFC 8785 JCS + detached JWS `EdDSA` verification, zero tenant/namespace/host leak on unauthenticated `GET /.well-known/agent-card.json`.
  - `a2a_extension_negotiation_tests`: `required: false` admits unmodified third-party clients; `required: true` under `asi-hard` refuses missing `A2A-Extensions` header (`#495`).
  - `a2a_cli_argv_hygiene_tests`: asserts zero secret or message body appears on argv across `send`, `reply`, `watch`, `subscribe`, and `notify` (`#10791`/`#10797`).
- **Upstream conformance & CI wiring:**
  - Run the upstream A2A `v1.0.1` conformance suite across `JSONRPC`, `GRPC`, and `HTTP+JSON` bindings.
  - Wire `scripts/test/test_a2a_integration_3636.py` into CI (`#9457`) and add the `docs/a2a/` surface-coverage gate (`#10784`).
- **Cross-SDK golden tests:** Validate `sdk/fixtures/a2a_envelope_v1_vector.json` and `sdk/fixtures/agent_card_jws_vector.json` in Rust, Python (`pytest`), and TypeScript (`jest`).
- **Day 14 benchmark gate (`w7` discipline):** Measure and publish reproduced p50/p95/p99 end-to-end send-to-wake latencies (Tier 1 UDS, Tier 2 mTLS gRPC, Tier 3 SSE/REST) on the pinned runner class before making any latency claim in release notes or docs.
