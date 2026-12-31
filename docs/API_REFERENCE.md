---
layout: doc
---
# ai-memory HTTP API Reference

Complete reference for every endpoint the `ai-memory serve` daemon
exposes. All endpoints are prefixed with `/api/v1/` unless noted.

## Base URL

Default: `https://127.0.0.1:9077`. The daemon serves TLS only (#3705,
"only encrypted data in transit"): with no `--tls-cert`/`--tls-key` it
issues itself a certificate from an installation-local CA under
`<key_dir>/tls/` (#3709), so point clients at that CA
(`curl --cacert <key_dir>/tls/local-ca.pem …`) or at the CA behind your
own `--tls-cert`.

Configure via `ai-memory serve --host <host> --port <port>`. Production
deployments should always bind TLS: `--tls-cert` + `--tls-key`.

## Authentication

### API key

When an `api_key` is configured (the top-level `api_key = "…"` field in
`config.toml`, or injected via `AI_MEMORY_API_KEY` by the Plan-C
container entrypoint — there is **no** `--api-key` CLI flag on `serve`),
every endpoint except `/api/v1/health` requires the header:

```
x-api-key: <key>
```

The header is the **only** credential channel.

Failure → **401** `{"error": "missing or invalid API key"}`. After repeated
authentication failures from the same TCP source (5 free failures, then a
backoff starting at 1 s and doubling to a 300 s ceiling — #2502), that
source receives **429** `{"error": "auth_backoff"}` with `Retry-After`
on every authenticated route, read or write, even when it presents a
correct key during the backoff window. `/health`, keyless daemons and the
mTLS-enforced `/sync` lane are not counted.

> **BREAKING CHANGE at v1.0.0 — `?api_key=` query credential REMOVED**
> ([#2032](https://github.com/alphaonedev/ai-memory-mcp/issues/2032) L1;
> deprecated since v0.7.0 by
> [#1574](https://github.com/alphaonedev/ai-memory-mcp/issues/1574)).
>
> `GET /api/v1/memories?api_key=<key>` used to authenticate. It no longer
> does: `api_key_auth` reads the credential from the `x-api-key` header
> and nothing else (`src/handlers/transport.rs`), so a caller still
> putting the key in the query string gets **401
> `{"error": "missing or invalid API key"}`** — the same body a caller
> with no credential at all gets.
>
> **Migration.** Move the credential from the query string to the header.
> Before (v0.7.0 – v0.10.0), now answered with 401:
>
> ```bash
> curl "https://127.0.0.1:9077/api/v1/memories?api_key=$KEY"
> ```
>
> After (v1.0.0):
>
> ```bash
> printf 'header = "x-api-key: %s"\n' "$KEY" | curl --config - https://127.0.0.1:9077/api/v1/memories
> ```
>
> **Diagnosing it.** The daemon emits a once-per-process WARN under the
> `http::auth` target when any request arrives carrying an `api_key=`
> query parameter, naming the header alternative. The per-request
> response is still a bare 401 — the WARN is in the daemon log, not on
> the wire. Grep for it before assuming a key-rotation problem.
>
> **Why.** URL-embedded credentials leak into access logs, `Referer`
> headers, and proxy logs (OWASP A07/A09). Every caller on the removed
> path is a credential already written to disk somewhere; rotate the key
> after migrating.

When mTLS fingerprint pinning is enforced (`--mtls-allowlist`), the
`/api/v1/sync/*` federation paths bypass the api-key check — the mTLS
handshake plus the `X-Memory-Sig` signed-message gate (#791/#1031) are
the stronger authentication step there.

`AI_MEMORY_REQUIRE_API_KEY=1` hard-refuses a keyless daemon start on
ANY bind host, including loopback (#1458).

### Agent identity — `X-Agent-Id`

Optional on writes. Identifies the caller for governance + attribution.

```
X-Agent-Id: ai:claude-opus-4.7@host.local
X-Agent-Id: alice
X-Agent-Id: host:prod-web-01:pid-12345-a1b2c3d4
```

Resolution (v0.7.0, header-first — the pre-v0.7.0 body-wins precedence
was the #874-class spoof vector):

1. The `X-Agent-Id` header is the **authoritative** identity slot.
2. A body `agent_id` field (or `?agent_id=` query param where
   accepted) is a *refinement* that MUST match the header-resolved id;
   a mismatch is rejected with **403**
   (`agent_id_body_header_mismatch` / `agent_id_query_header_mismatch`).
3. With no header and no body claim, a per-request anonymous id
   (`anonymous:req-<uuid8>`) is synthesized and logged at WARN.
4. **mTLS certificate binding (v1.0.0, #8357).** When the operator sets
   `AI_MEMORY_MTLS_AGENT_BINDING_MAP`, the presenting client
   certificate's agent id is the effective `X-Agent-Id`. A claimed
   `X-Agent-Id` that differs is rejected with **403**
   (`agent_id_certificate_mismatch`) under
   `AI_MEMORY_MTLS_AGENT_BINDING=enforce`, or rewritten to the
   certificate's agent under `warn`. On `/api/v1/sync/*` a certificate
   that maps to no agent is rejected with **403**
   (`agent_id_certificate_unmapped`) under `enforce`. A body or query
   `agent_id` that differs from the certificate-bound header is then
   rejected by rule 2.
5. **Enforce funnel (v1.0.0, #9341).** Under
   `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=enforce` with at least one
   per-agent key enrolled, a request that names a principal in
   `X-Agent-Id` without proving it is refused **403**
   `{"error":"attested_identity_required"}` at the authority layer, before
   any handler, on every route except the probes (`/health`, `/metrics`,
   `/api/v1/metrics`, `/api/v1/monitoring/*`) and `/api/v1/sync/*`. Proof is
   the agent's enrolled per-agent api-key or a client certificate mapped to
   that agent (#8590); the shared api-key proves no principal. A header
   naming an `anonymous:*` id is a named assertion and is refused the same
   way. A request with no `X-Agent-Id` (or an empty one) is the anonymous
   per-request principal and is not refused here. The refusal holds with or
   without enrolled per-agent keys and with or without a configured shared
   key (3-agent vote (71472661)). Operators running `enforce` with only the
   shared key must enrol per-agent keys (`ai-memory agents bind-api-key`) or
   map client certificates before named callers can act, or select
   `advisory`. Under `advisory` the request is served and reported: a WARN
   once per (presented key, claimed id) with the id escaped, plus a counter;
   nothing is persisted.
   **Body and query principal claims (PR 9390).** Under `enforce`, with any
   number of per-agent keys enrolled (including zero), a request body
   `agent_id` on `POST /api/v1/session/start` and `POST /api/v1/memory_reflect`
   is held to the same rule: absent, the request acts as the authority
   principal (the proven agent, or the server-minted anonymous principal of
   a shared-key caller); equal to the PROVEN principal, it is accepted;
   anything else (a shared-key or anonymous caller naming an agent, or a
   proven caller naming a different agent) is refused with the same **403**
   `{"error":"attested_identity_required"}` before any read or write. Every
   other body or query `agent_id` / `as_agent` either must equal the
   header-resolved caller (mismatch refused) or names another agent as data
   (a share recipient, a list filter); none becomes the acting principal.
   Under `advisory` the body claim is served and reported like the header
   claim; `off` is unchanged.
6. A present `X-Agent-Id` that is malformed, reserved or not visible ASCII
   is refused **400** `VALIDATION_FAILED` on every gated route (#9342); it
   is never served as `anonymous:invalid`.

Validation pattern: `^[A-Za-z0-9_\-:@./]{1,128}$`.

#### Identity ladder and required credentials (#8590)

| Binding | Required credential | Legacy IDOR/admin gate category |
|---|---|---|
| Claimed | Shared transport API key (when configured) plus a self-asserted `X-Agent-Id` | `Claimed`; refused for a named principal by an armed `enforce` gate |
| API key | Enrolled per-agent `X-API-Key` bound to the effective caller | `KeyAuthenticated` |
| Signature attested | Reserved per-request signed envelope; not produced by the current HTTP resolver | `SignatureAttested` (reserved) |
| Client certificate | Verified client certificate with an active operator fingerprint-to-agent mapping matching the effective caller | `KeyAuthenticated` for legacy gate eligibility; distinct `client_cert` authority/audit provenance |

The mapped certificate has the strongest identity precedence (#8357). It
satisfies the legacy gate even when the caller presents the shared API key;
it does not bypass the transport API-key requirement on ordinary routes.
Certificate/header conflicts still refuse under certificate-binding `enforce`.
An absent, unmapped or `off` binding supplies no certificate proof. No HTTP
header can substitute for the server's typed certificate context. The existing
zero-enrollment activation rule for the IDOR gate is unchanged.

### Admin-gated endpoints (v0.7.0 #943/#945/#946 cluster)

Corpus-scale endpoints require an **admin** caller: `GET /stats`,
`POST /gc`, `GET /export`, `POST /import`, `GET /agents`,
`POST /forget`, `GET /namespaces` (list form), `GET /taxonomy`,
`GET /archive`, `GET /archive/stats`, the seven `/skill/*` routes, and
`PUT /agents/{id}/pubkey` (#1539 — bind an agent's Ed25519 attestation
public key: body `{"pubkey_b64": "<base64 32-byte key>", "nonce": "...",
"proof_b64": "..."}`, response `{"bound": true, "agent_id": "..."}`; the
pubkey is validated as a real curve point and the agent must already be
registered. **v1.0.0 [#3464](https://github.com/alphaonedev/ai-memory-mcp/issues/3464)
— proof of possession is REQUIRED**: take a single-use nonce from
`POST /agents/{id}/pubkey/challenge` (same admin gate, body
`{"pubkey_b64": "..."}`, response `{nonce, expires_at, transcript_b64}`),
sign the domain-separated transcript with the CANDIDATE key's private half,
and present it. Admin authority says a caller may enroll a key; it never
said WHICH key, and before #3464 anyone holding the admin role could bind a
key they controlled to another agent's id and then mint `agent_attested`
writes as that agent. Every failure mode — unknown, expired or
already-consumed nonce, wrong agent, wrong key, bad signature — returns the
same opaque `403`, so the endpoint is not an oracle. Candidate proof admits
only first bootstrap or a same-key retry; distinct replacement requires a
current-key-signed lineage succession. Every binding is kept in the
append-only `agent_pubkey_history` ledger (schema v97) so writes an older key
already attested stay verifiable against it. Gives attesting
clients a first-party enrollment surface instead of an out-of-band DB
write — store-path attestation is required by default on the HTTP direct-write surface only since v1.0.0 (#1985, correcting #1751; MCP/CLI stay permissive)
(#1751; opt out with `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0`)).
The admin allowlist is `[admin] agent_ids = [...]` in `config.toml`
(plus `AI_MEMORY_ADMIN_AGENT_IDS`); when empty (the default) these
endpoints return **403** to every caller. Per
[#1570](https://github.com/alphaonedev/ai-memory-mcp/issues/1570), on a
deployment with **no `api_key` configured**, a bare self-asserted
`X-Agent-Id` naming an admin id is NOT trusted for admin-role
resolution (boot emits a WARN); set `AI_MEMORY_ADMIN_HEADER_TRUST=1`
only to restore the legacy header-trust posture on isolated/mTLS-fronted
deployments. `POST /agents/{id}/pubkey/challenge` and `PUT /agents/{id}/pubkey`
additionally require a credential-bound admin (the admin's own enrolled
per-agent `X-API-Key` or an active verified certificate mapping to that admin),
not a claimed header (#8494, #8590); a refusal is a 403 with a
forensic audit row. For the Postgres enrollment/refresh/HTTP sequence and the
SQLite-only `agents bind-key` distinction, see [ADMIN_GUIDE, SQLite and Postgres
bootstrap](ADMIN_GUIDE.md#sqlite-and-postgres-bootstrap-8537) (#8537).
`POST /agents/{id}/api-key` and
`POST /agents/{id}/api-key/revoke` carry the same requirement (#8535): a
claimed admin header is a `403` with a forensic audit row (reason
`claimed_admin_not_key_authenticated`), and a malformed `{id}` is a `400`
before any audit row is written (#8536). On all four credential routes the
`AI_MEMORY_ADMIN_HEADER_TRUST=1` opt-in works only while this daemon's enrolled registry is empty (bootstrap, or after every key is revoked; emptiness is confirmed by an authoritative store read, and a store error refuses, recorded with reason `header_trust_refused_registry_unreadable`) (#8574):
once any per-agent api key is enrolled it is ignored, in every identity mode,
and the refusal is a `403` with a forensic audit row (reason
`header_trust_refused_registry_enrolled`).

### mTLS (Layer 2 peer mesh)

When `--mtls-allowlist` is set, every TCP connection must present a
client certificate whose SHA-256 fingerprint appears (hex, optional
`:` separators, `#` comments) on the allowlist file. Peers without a
listed cert cannot even open the TCP connection.

See `docs/ADMIN_GUIDE.md` § "Peer-mesh security" for setup.

## Response envelopes

### Compression (v0.7.0, #1579 B4)

The daemon gzip-compresses responses when the request advertises
`Accept-Encoding: gzip` (standard `tower-http` CompressionLayer;
measured ~4.6× smaller recall payloads). Requests without the header
receive identity-coded responses, byte-identical to earlier releases.
The SSE surface (`GET /api/v1/approvals/stream`) is never compressed —
`text/event-stream` is exempted so events flush immediately.

### Success (2xx)

JSON body, shape depends on endpoint. Common patterns:

```json
{ "memory": { … } }
{ "memories": [ … ], "count": 5 }
{ "id": "abc123" }
{ "ok": true }
```

### Error (4xx, 5xx)

Uniform envelope:

```json
{ "error": "descriptive message" }
```

Status codes you'll commonly encounter:

| Code | Meaning |
|------|---------|
| 200 | OK |
| 201 | Created |
| 202 | Accepted — governance pending |
| 400 | Bad request — validation, parse, or limit error |
| 401 | Unauthorized — missing / invalid API key |
| 403 | Forbidden — governance denied |
| 404 | Not found |
| 409 | Conflict — duplicate `(title, namespace)`, or stale `If-Match` |
| 429 | Per-agent write quota exhausted — see below |
| 500 | Internal server error |
| 503 | Service unavailable — admission-control shed, or `/health` reporting unhealthy |

**`If-Match` (the row's `version`) is a NODE-LOCAL token (#4216).** The server
sends no `ETag` header; the version is returned in the body. It
moves on every local edit (the documented non-bumping decay sweep, #1036,
aside) AND on a federation merge that changes the row's user data (`GREATEST(local, remote) + 1`), so a client that read a row before a
merge gets `409` instead of silently overwriting the merged edit. Two nodes
that merge and bump independently can hold different versions for the same
converged content: the token guards a client against a concurrent write on the
node it talks to, not across replicas. An inbound replicated `version` above
2^62 is refused (per item), and one more than 2^32 above the local row, or above
2^40, is clamped when merged (#4218, #4373).

### 429 — per-agent write quotas

**429 is a real response code on the primary write surfaces.** It is
returned when the calling agent's per-agent quota row (daily memories,
storage bytes, or daily links — see Limits below) is exhausted. Body:

```json
{ "code": "QUOTA_EXCEEDED", "error": "…", "limit": "memories_per_day",
  "current": 1000, "max": 1000, "agent_id": "alice" }
```

Emitting surfaces, verified in the daemon:

| Surface | Site |
|---|---|
| `POST /api/v1/memories` | `src/handlers/create.rs` |
| `PUT /api/v1/memories/{id}` (storage-byte growth on update) | `src/handlers/memories/update.rs` |
| `POST /api/v1/links` | `src/handlers/links/create.rs` |
| `POST /api/v1/consolidate` | `src/handlers/power_consolidation.rs` |
| `POST /api/v1/signals` | `src/handlers/coordination.rs` |
| `POST /api/v1/sync/push` (federation receive) | `src/handlers/federation_receive.rs`, `federation_signing_check.rs` |
| any Postgres-backed route surfacing `StoreError::QuotaExceeded` | `src/handlers/postgres_gate/store_err.rs` |

The federation-receive 429 additionally carries `x-quota-reset-at` (UTC
midnight) and `x-quota-limit` headers.

**`POST /api/v1/memories/bulk` does not 429 per row.** A quota-rejected
row is folded into `errors[]`. The HTTP status follows the live #2588
contract in the bulk section below: `200` only when every submitted row
landed as its own distinct row; `207 Multi-Status` on a partial
application; `429` (dominant cause) when **nothing** persisted and quota
was the worst rejection. A wholly quota-rejected batch is therefore
`429`, not `200`.

Read operations (`GET /recall`, `/search`, `/memories`, …) are not charged
against write quotas. Authenticated read and write routes may nevertheless
return 429 with `{"error":"auth_backoff"}` and `Retry-After` when their TCP
source is in authentication-failure backoff. Ordinary missing or invalid
credentials return 401 before backoff begins.

## Limits

- Bulk / list / sync page-size cap: **1000 items by default**
  (`/memories/bulk`, `/sync/push`, and the per-page cap on list
  responses). **Operator-tunable** (#1156 follow-up) via the
  `[limits].max_page_size` config field or the `AI_MEMORY_MAX_PAGE_SIZE`
  env var (precedence: env > config > compiled default `1000`). The cap
  bounds per-request in-memory materialization to guard against OOM
  under an unbounded `limit=`. `/import` is capped at the **compiled**
  `MAX_BULK_SIZE` (1000), independent of `max_page_size`.
- Request body size: **2 MiB** (`HTTP_BODY_LIMIT_BYTES` in `src/lib.rs`).
- Recall: capped at **50** per request.
- Sync/since: capped at **10,000** per request.
- Per-agent write quotas (daily memories, storage bytes, daily links)
  are **operator-tunable** via `[limits].max_memories_per_day` /
  `max_storage_bytes` / `max_links_per_day` (or the matching
  `AI_MEMORY_MAX_*` env vars). Defaults: 1000 memories/day, 100 MiB,
  5000 links/day. See [`CONFIG_SCHEMA.md`](CONFIG_SCHEMA.html).
- **Per-agent write quotas are enforced and return 429** (see the 429
  section above): daily memories, storage bytes, and daily links, charged
  per authenticated agent. There is no requests-per-second throttle; the
  quotas are daily counters plus a storage ceiling, not a rate limiter.
- **A global in-flight concurrency cap is enforced by default and returns
  503** (see Admission control below). It is global, not per-client.
- All writes contend for a single `Mutex<Connection>` on the SQLite
  backend. Batch or throttle at the caller.

### Admission control — overload shedding (#1733 Pillar-4 4.A; default-on since #2032 M3)

**Admission control is ON by default.** The daemon admits at most `n`
concurrent in-flight requests and **sheds** the rest at the outermost
layer — before the timeout future, body decode, or any handler work.

`n` resolves as a **tri-state** (`[limits].max_inflight_requests` /
`AI_MEMORY_MAX_INFLIGHT_REQUESTS`; env > config > compiled default):

| Value | Effective cap |
|---|---|
| **unset** (the default) | `clamp(available_parallelism × 64, 256, 4096)` — CPU-scaled, so 256 on a small node and up to 4096 on a large one |
| positive `n` | exactly `n` |
| **explicit `0`** | **disabled** — no admission layer is composed |

Only an *explicit* `0` disables it. Unset resolves to the CPU-scaled
default (`config::resolve_default_max_inflight_requests`), so a single
authenticated caller cannot saturate the daemon's one
`Arc<Mutex<Connection>>` for a denial of service. This is the safer
posture and it is the one you get with no configuration.

A shed request answers **503** with `Retry-After: 1`:

```json
{ "error": "server_overloaded", "code": "OVERLOADED", "max_inflight": 512 }
```

`GET /api/v1/health`, `GET /api/v1/metrics`, and the bare `GET /metrics`
are **EXEMPT** from the cap so liveness/readiness probes and Prometheus
scrapes survive an overload (otherwise the orchestrator's health probe
would be shed, the node killed, and graceful shedding would become a
crash-loop). Shed events increment the `ai_memory_admission_shed_total`
Prometheus counter and emit a sampled WARN.

**Sizing note.** A client that holds many long-lived concurrent requests
(streaming, slow embedding round-trips) consumes permits for their whole
duration. If you see 503/`OVERLOADED` under a load you consider normal,
raise the cap explicitly rather than setting `0` — `0` removes the DoS
floor for every caller.

## The `Memory` object

```json
{
  "id": "uuid-v4",
  "tier": "mid",
  "namespace": "global",
  "title": "Memory title",
  "content": "Memory body",
  "tags": ["tag1", "tag2"],
  "priority": 5,
  "confidence": 0.95,
  "source": "api",
  "access_count": 3,
  "created_at": "2026-04-19T10:30:00Z",
  "updated_at": "2026-04-19T10:30:00Z",
  "last_accessed_at": "2026-04-19T12:00:00Z",
  "expires_at": "2026-04-26T10:30:00Z",
  "metadata": {
    "agent_id": "ai:claude-opus-4.7",
    "scope": "private",
    "custom_field": "value"
  }
}
```

`tier` is one of `"short"` | `"mid"` | `"long"` (see `Tier` enum in
`src/models/memory.rs`). `last_accessed_at` and `expires_at` are omitted
from the JSON when not set — they are NOT serialized as `null`.

Fields marked in `metadata` are preserved across update / upsert /
sync / consolidate.

---

## Health + metrics

### `GET /api/v1/health`

No authentication required — this endpoint is exempt from the api-key
middleware (`src/handlers/transport.rs::api_key_auth`) and from admission
control, so probes survive an overload. It reads **no request headers**;
`X-Agent-Id`, `X-Peer-Id` and mTLS peer identity are not consulted, so a
200 here proves transport reachability only, never authentication.

**Status codes**

| Code | When |
|---|---|
| **200** | connection answers SQL, FTS5 index is reachable, and the cached FTS5 integrity verdict is not `failed` |
| **503** | the DB connection or the FTS5 reachability probe errored, **or** the cached FTS5 integrity verdict is `failed` |

That is the whole failure contract (`health_status_code`,
`src/handlers/transport.rs`). Write your orchestrator probe against it:
the endpoint **does** take the node out of rotation, so a probe that only
checks for HTTP reachability will mask a corrupted FTS5 index.

**Response body (200 and 503 alike)**

```json
{
  "status": "ok",
  "service": "ai-memory",
  "version": "1.0.1",
  "embedder_ready": true,
  "federation_enabled": false,
  "checks": {
    "connection": "ok",
    "fts_index": "reachable"
  },
  "fts_integrity": {
    "status": "ok",
    "checked_at": "2026-07-30T04:11:22+00:00",
    "interval_secs": 21600
  }
}
```

| Field | Meaning |
|---|---|
| `status` | `"ok"` on 200, `"error"` on 503 |
| `version` | the daemon's package version |
| `embedder_ready` | an embedder is wired on this node (semantic recall available) |
| `federation_enabled` | federation is configured on this node |
| `checks.connection` | `"ok"` \| `"error"` — the SQL liveness ping |
| `checks.fts_index` | `"reachable"` \| `"error"` \| `"not_applicable"` (Postgres backend) — a bounded MATCH proving the FTS5 module is registered and its shadow tables are readable. **REACHABLE, not VERIFIED.** |
| `fts_integrity.status` | the deep verdict — see below |
| `fts_integrity.checked_at` | RFC3339 instant the verdict was produced, or `null` if none has completed |
| `fts_integrity.interval_secs` | the configured check cadence |
| `webhook_audit_delivery` | webhook delivery-audit persistence for this process (#3659) as a signal object: `state: "available"`, `observed_at_seconds`, and `value` with `status_persisted_total` (ack/failed transitions that reached `subscription_events`), `failed_by_stage` (`open` / `status_update` / `status_no_row` / `dispatch_counter`), `failed_total`, `last_persisted_at_seconds` / `last_failure_at_seconds` (`null` = none since boot), `failing_now` and `actionable` (`true` once any delivery's persisted history is known to disagree with the wire outcome). Carries no subscription or correlation id. Does not affect the HTTP code. |

**The FTS5 integrity verdict is CACHED, not per-request** (#2579). The
full FTS5 `'integrity-check'` re-tokenizes the whole corpus and is
prepared by SQLite as a writer, so running it per probe held the WAL
write lock and blew past a Kubernetes default `timeoutSeconds: 1` on
exactly the largest corpora. It now runs on its own connection on a
background cadence — default **21600 s (6 h)**, tunable via
`AI_MEMORY_FTS_INTEGRITY_INTERVAL_SECS`; `0` disables it. The first pass
fires at a random offset within 5 minutes of boot and each subsequent
pass carries ±20% jitter, so a fleet restart does not check in lockstep.

| `fts_integrity.status` | Meaning | Effect on the HTTP code |
|---|---|---|
| `ok` | a check completed clean within the freshness window | 200 |
| `pending` | no check has completed yet on this process | 200 |
| `stale` | the last `ok` is older than 3 intervals — the checker stopped running | 200 |
| `disabled` | `AI_MEMORY_FTS_INTEGRITY_INTERVAL_SECS=0` | 200 |
| `failed` | a check returned `SQLITE_CORRUPT` / `SQLITE_CORRUPT_VTAB` | **503** |

Only a confirmed corruption takes the node out of rotation. `pending` /
`stale` / `disabled` are *no assertion*, not *failed assertion* —
503-ing on those would deadlock a rolling restart across a fleet.
Correspondingly, **a 200 does not mean the index was just verified**: it
can be up to `interval_secs` old, or never checked at all. Alert on
`fts_integrity.status` being `stale` or `disabled` separately from the
HTTP code, and use `ai-memory doctor` to run the deep check on demand.

An operational error such as `SQLITE_BUSY` retains the previous verdict
rather than recording a failure, so the cadence introduces no false-503
class.

**A `failed` verdict is DURABLE across restart (v1.0.0,
[#2630](https://github.com/alphaonedev/ai-memory-mcp/issues/2630)).** `/health`
is scraped as a liveness probe, and an orchestrator answers a failing liveness
probe by RESTARTING the container — which used to clear the verdict, because it
lived only in process memory: the new process started `pending`, answered `200`,
and served keyword recall over a corrupt index for the whole startup-spread
window before the next check re-failed it, every restart. A completed verdict is
now recorded beside the database as `<db-path>.fts-verdict` and adopted at boot,
so a failure survives the restart until a fresh check clears it. Notes for
operators:

- **Only a failure is recorded.** A passing check REMOVES the file; a clean boot
  still starts `pending`. A pass a *previous* process performed is never
  re-presented as this process's assertion.
- **A node that boots with an adopted failure skips the startup spread** and
  re-checks immediately, so a real repair (`INSERT INTO
  memories_fts(memories_fts) VALUES('rebuild')`) is re-verified in seconds
  rather than after a full jittered interval — restart is now the fast
  *re-verification* lever instead of the fast *reset* lever. Only already-failed
  nodes skip the spread, so fleet desynchronisation is unchanged.
- **A file that exists but cannot be read or parsed reads as a FAILURE** (fail
  closed). It is self-healing: the first passing check clears it.
- **With the checker disabled (`…INTERVAL_SECS=0`) the record is NOT adopted** —
  nothing would ever run to clear it, so adopting would fence the node at 503
  with no in-band way back. The file is kept, and its presence is announced at
  WARN; re-enable the cadence to have it adopted and re-verified.
- The file is sqlite-only and sits beside the database, so it travels with the
  same volume and backup as the corpus it describes. It holds no memory content
  — one line: a format tag, `failed`, and a UNIX timestamp.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://127.0.0.1:9077/api/v1/health
curl -sS https://127.0.0.1:9077/api/v1/health | jq .fts_integrity
```

### `GET /metrics` and `GET /api/v1/metrics`

Prometheus text exposition format. Scrape from Prometheus, alertmanager,
or Grafana Agent.

```bash
curl https://127.0.0.1:9077/metrics
```

Both paths are **exempt from admission control** (#1733 / #2032 M3) so
Prometheus keeps scraping under overload. Since #2583 the steady-state
scrape does **no database work** — every value is pre-computed by
background refreshers — so its cost is independent of corpus size and of
scrape rate. The one exception is a cold prime: a process whose gauge
refresher has never run (a router built without the daemon loop, or
`AI_MEMORY_METRICS_GAUGE_REFRESH_SECS=0`) pays a single `COUNT` on its
FIRST scrape, rather than serving a `0` that is indistinguishable from an
empty corpus.

Series an operator should wire alerts to (canonical registration:
`src/metrics.rs`):

| Series | Type | Meaning |
|---|---|---|
| `ai_memory_memories` | gauge | Corpus size. Refreshed on a paced loop (`AI_MEMORY_METRICS_GAUGE_REFRESH_SECS`, default `60`; `0` disables the loop), not per scrape. |
| `ai_memory_memories_refreshed_at_seconds` | gauge | UNIX seconds at which the gauge above was last recomputed; `0` = never. **Not optional — alert on `time() - ai_memory_memories_refreshed_at_seconds`.** Without it a dead refresher would freeze a plausible-looking count forever, including through a mass deletion, while Prometheus `up` stayed `1`. |
| `ai_memory_admission_shed_total` | counter | Requests shed by admission control with a typed `503`. |
| `ai_memory_log_pipeline_active` | gauge | 1 when the configured operational log sink is installed and receiving events; 0 when logging is disabled (#3651). |
| `ai_memory_log_records_delivered_total` | counter | Log records written to the configured sink without error. Present only while a log pipeline is active (#3651). |
| `ai_memory_log_write_failures_total` | counter | Failed writes and flushes of the configured log sink; each lost at least one record (#3651). |
| `ai_memory_log_queue_dropped_total` | counter | Log records dropped because the sink's worker queue was full (#3651). |
| `ai_memory_log_last_delivery_seconds` | gauge | UNIX time of the most recent successful log delivery. Absent until the first delivery; never `0` (#3651). |
| `ai_memory_audit_trail_active` | gauge | 1 when the flat audit trail (`[audit].enabled`) is recording in this process; 0 when auditing is off (#3975). |
| `ai_memory_audit_records_written_total` | counter | Audit events written and flushed without error. Present only while the trail is active (#3975). |
| `ai_memory_audit_write_failures_total` | counter | Audit writes or flushes that failed; each may be a lost event (a failed flush whose line reached the file leaves no gap). Run `ai-memory audit verify` for the actual gaps (#3975). |
| `ai_memory_audit_last_write_seconds` | gauge | UNIX time of the most recent successful audit write. Absent until the first write; never `0` (#3975). |
| `ai_memory_audit_trail_latched` | gauge | 1 while this process refuses mutating operations because its audit trail failed under `AI_MEMORY_REQUIRE_AUDIT_TRAIL`; 0 otherwise. Exported only when that mode is on (#4400). |
| `ai_memory_recall_embed_degraded_total` | counter | Recalls that exceeded `AI_MEMORY_RECALL_EMBED_BUDGET_MS` and degraded to keyword (#2577). |
| `ai_memory_rerank_budget_degraded_total` | counter | Recalls whose cross-encoder stage was skipped pre-flight under `AI_MEMORY_RERANK_BUDGET_MS`, shipping the hybrid ordering (#2608). |
| `ai_memory_query_embed_cache_hits_total` | counter | Query-embedding cache hits (#2577). |
| `ai_memory_embed_task_failed_total{surface}` | counter | HTTP-path embed/rerank tasks run on the blocking pool that did not complete (a panic or runtime shutdown), by surface (`bulk`, `create`, `update`, `check_duplicate`, `recall`, `rerank`, `smart_load`, `reflect`). Each request degraded as on an embed failure or failed closed; any increment is a bug to investigate (#4089). |
| `ai_memory_corrupt_provenance_rows_total{column}` | counter | Rows skipped by a discovery scan because a provenance column would not open (e.g. `encrypted_envelope`, #2383). |
| `ai_memory_fed_quarantined_unattributed_total` | counter | Inbound relayed memories quarantined by the route-IN provenance gate (`AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`, #2966). Always zero when the quarantine knob is off (the singleton and team shapes unless set; the federated, hive and production shapes force it on); a non-zero rate means a peer is relaying provenance-less content this node is black-holing until dequarantine. Pairs with the `federation.quarantine.unattributed` WARN. |
| `ai_memory_operator_dequarantined_total` | counter | The route-OUT twin (#2402): quarantined memories released by an OPERATOR through `ai-memory quarantine release` or `POST /api/v1/admin/quarantine/{id}/release`. Each increment also appends a `memory.dequarantined` signed-chain row naming the authenticated caller, in the same transaction as the state change; a no-op release does not increment. Pairs with the `quarantine.operator_release` WARN. |
| `ai_memory_hnsw_evictions_total`, `ai_memory_hnsw_size` | counter, gauge | Vector-index pressure; see `AI_MEMORY_VECTOR_INDEX_CAPACITY`. |
| `ai_memory_federation_push_dlq_depth`, `..._quarantined_by_cause_total{cause}` | gauge, counter | Federation push-DLQ backlog and its cause breakdown. |
| `ai_memory_federation_peer_configured{peer}` | gauge | `1` per peer in this node's configured membership (#3654). The census: a peer that never answers is still listed. |
| `ai_memory_federation_peer_last_attempt_timestamp_seconds{peer,direction}`, `..._last_success_timestamp_seconds{peer,direction}` | gauge | UNIX seconds, on THIS node's clock, of the last attempted and the last successful exchange with the peer. `direction` is `pull` (our catch-up of the peer) or `push` (our writes to it); a push only counts as a success when the peer applied it. Absent until first observed, never a fake `0` (#3654). |
| `ai_memory_federation_peer_consecutive_failures{peer,direction}`, `ai_memory_federation_peer_failures_total{peer,direction,class}` | gauge, counter | Failure streak since the last success, and failures by closed-set `class` (`unauthorized`, `throttled`, `rejected`, `server_error`, `unreachable`, `bad_response`, `not_applied`, `task_failed`, `other`) (#3654). |
| `ai_memory_federation_pull_rows_refused_total{reason}` | counter | Delivered `/sync/since` rows refused and recorded by the receiver; the pull cursor passes them. Closed-set `reason`: `unparseable_ts`, `unparseable_body`, `invalid_memory`, `namespace_scope`, `content_attestation`, `hold_stalled`, `permanent_apply` (#8788/#8789/#10407). |
| `ai_memory_federation_peer_clock_skew_seconds{peer}` | gauge | Peer clock minus local clock from the `Date` header of the peer's last catch-up (pull) response, whole seconds; absent on a node that runs no catch-up loop. Measured, never used as a freshness timestamp (#3654). |
| `ai_memory_federation_peer_push_dlq_depth{peer}`, `..._push_dlq_oldest_failed_timestamp_seconds{peer}` | gauge | Per-peer push-DLQ backlog and its oldest pending failure, refreshed each replay tick; the oldest-failure series is absent when the backlog is empty (#3654). |
| `ai_memory_federation_catchup_interval_seconds` | gauge | The configured catch-up cadence, so a stalled catch-up worker is alertable as `time() - last_attempt{direction="pull"}` exceeding a few intervals. Present only while a catch-up loop runs: a node with no catch-up loop exports no sample at all, never a `0` (#3654). |
| `ai_memory_webhook_audit_status_persisted_total`, `ai_memory_webhook_audit_update_failed_total{stage}`, `ai_memory_webhook_audit_last_failure_at_seconds` | counter, counter, gauge | Webhook delivery-audit bookkeeping (#3659): status transitions that reached `subscription_events`, and bookkeeping failures by stage (`open` \| `status_update` \| `status_no_row` \| `dispatch_counter`; closed set, pre-touched to `0`). The wire counters above say a delivery happened; these say whether its HISTORY was persisted. Any `update_failed_total` increment means `doctor`'s success rate and K7 replay decisions read a history that disagrees with the wire; the ERROR log line carries the subscription and correlation id. |
| `ai_memory_deferred_audit_drainer_terminal_state` | gauge | Terminal state of the deferred-audit drainer supervisor: `0` = running/graceful, `1` = sink unresolved past `max_restarts`, `2` = sink panicked past `max_restarts` (#3164). **Page on any non-zero value** — the daemon keeps serving requests, but governance refusals are no longer reaching `signed_events` on that node, so it is audit-degraded until restarted. |

This table is the operationally load-bearing subset, not the full
registry — scrape the endpoint for the complete list.

`GET /api/v1/health` additionally reports a cached
`fts_integrity: {status, checked_at, interval_secs}` verdict. The FTS5
integrity check re-tokenizes the whole corpus and is prepared by SQLite
as a WRITER, so since #2579 it runs on its own paced background
connection (`AI_MEMORY_FTS_INTEGRITY_INTERVAL_SECS`, default 6 h, `0` =
`disabled`) rather than on every probe. A cached `failed` still answers
**503**; an `ok` verdict older than three intervals degrades itself to
`stale` so a dead checker cannot re-present its last pass; `pending`
means no check has completed yet. `ai-memory doctor` runs the same deep
check on demand.

### `GET /api/v1/stats`

Structured database stats (counts by tier/namespace, links, size,
last GC). **Admin-gated** (#946 cluster). SQLite and PostgreSQL both emit
`by_tier` and `by_namespace` as the documented lists below. The **count
field names are not identical** across backends (#3416):

- **SQLite** (default) serializes `models::Stats` directly. The raw
  physical row count is `total`. There is **no** `storage_backend`
  field and **no** `total_memories` alias on this envelope.
- **PostgreSQL** (`postgres_stats_envelope`) aliases that count as
  `total_memories` and adds `storage_backend: "postgres"`. It does
  **not** emit `dim_violations` / `index_evictions_total` (those stay
  on the sqlite `Stats` serialization).

MCP `memory_stats` is the sqlite shape (`total`). Prefer `live` over
either count when reconciling against boot's LIVE inventory (#2334).

Query:

- `summary=1` (`true`/`yes` also accepted) — totals + `by_tier` only;
  omits `by_namespace`. Unknown values are **400**.
- `by_namespace_limit` — top-N namespaces by count (default **20**, max
  **100**). Remainder folds into `others: {count, namespace_count}`. Memory
  totals (`total` on sqlite / `total_memories` on postgres, plus `live`,
  `expired_pending_gc`, `substrate`) are unchanged.

SQLite example (the default daemon):

```json
{
  "total": 150,
  "live": 145,
  "expired_pending_gc": 5,
  "substrate": 0,
  "by_tier": [{"tier":"short","count":20},{"tier":"mid","count":100},{"tier":"long","count":30}],
  "by_namespace": [{"namespace":"global","count":90}],
  "by_namespace_total": 1,
  "truncated": false,
  "expiring_soon": 5,
  "links_count": 23,
  "db_size_bytes": 524288,
  "dim_violations": 0,
  "index_evictions_total": 0
}
```

A postgres daemon answers the same lists with `"total_memories": 150`
and `"storage_backend": "postgres"` instead of `"total"`. Do not send
or expect `"storage_backend": "sqlite"` — that key is absent on sqlite.

## Memory CRUD

### `POST /api/v1/memories` — create

```json
{
  "title": "Quick note",
  "content": "Content",
  "tier": "mid",
  "namespace": "global",
  "tags": ["urgent"],
  "priority": 7,
  "confidence": 0.9,
  "source": "api",
  "kind": "observation",
  "ttl_secs": 604800,
  "expires_at": "2026-05-08T10:30:00Z",
  "metadata": {"custom": "data"},
  "agent_id": "alice",
  "scope": "private",
  "signature": "base64-std-detached-ed25519-sig",
  "created_at": "2026-05-08T10:30:00Z"
}
```

`ttl_secs` and create-time `expires_at` are HTTP-only. MCP `memory_store`
applies the tier TTL; set an explicit expiry afterwards with `memory_update`
(`expires_at`). See the HTTP ↔ MCP parameter coverage table at the bottom of
this document.

An optional `kind` field is also accepted. Omitting it keeps the
`observation` default; a supplied value MUST be one of the **16**
canonical `MemoryKind` slugs (`src/models/memory.rs::MemoryKind::all()`;
see [`docs/memory-kind-vocab.md`](memory-kind-vocab.html)):

`observation`, `reflection`, `persona`, `concept`, `entity`, `claim`,
`relation`, `event`, `conversation`, `decision`, `goal`, `plan`, `step`
(v0.8.0 Pillar-2 typed-cognition, #1709), `told`, `instruction`,
`intervention` (v1.0.0 epistemic typing, #1945).

Anything else is rejected with **400** (#1467 — this endpoint previously
coerced an unknown `kind` to `observation`; it now rejects to match the
CLI and MCP surfaces).

The create receipt (including a re-store that upserts over a live
`(title, namespace)` row) carries `embed_status` and `embed_status_reason`
only when the write ends with no vector stored: `embed_status` is `skipped`
or `failed`, and `embed_status_reason` is `embedding_failed` or the
skip cause (`no embedder configured` on a content-changing update with no
embedder). When the vector is stored, or
there was nothing to embed, both keys are absent. The same two fields, with
the same rule, appear on the `PUT` update receipt and on the MCP
`memory_store` / `memory_update` receipts.

#### Agent attestation (`signature` + `created_at`) — #626 Layer-3

A caller MAY present a detached Ed25519 `signature` to upgrade the write
from a **claimed** `agent_id` to a cryptographically **attested** one.
The signature is computed over the canonical `SignableWrite` envelope
(`agent_id` + `namespace` + `title` + `kind` + `created_at` +
`sha256(content)`) and encoded as **standard base64**. When `signature`
is present, `created_at` (RFC 3339) is **required** — it is the exact
timestamp that was signed.

- The daemon verifies the signature against the agent's bound public key
  (registered via `memory_agent_register` + bind-key). On success it
  stamps `metadata.attest_level = "agent_attested"` and **adopts the
  signed `created_at` verbatim**.
- A `signature` whose `created_at` is outside a **±300 s** freshness
  window is rejected.
- `created_at` MUST be the **canonical storage-stable rendering**
  ([#3422](https://github.com/alphaonedev/ai-memory-mcp/issues/3422)): UTC with
  the `+00:00` offset (never `Z`), microseconds truncated, and 0/3/6 fractional
  digits — the shortest width that represents the value exactly. It is the only
  rendering BOTH backends return byte-for-byte (postgres stores `created_at` as
  `TIMESTAMPTZ` and re-renders the readback), and the signed envelope commits to
  it as TEXT, so any other rendering would persist a row whose signature could
  never be re-derived. Anything else is a **400** naming the string to sign.
  See [`docs/attestation.md`](attestation.md#created_at-must-be-the-canonical-storage-stable-form-3422).
- As of v0.9.0 ([#1751](https://github.com/alphaonedev/ai-memory-mcp/issues/1751)), an unsigned write is **rejected** by default
  (`403 ATTESTATION_FAILED`) rather than landing `metadata.attest_level =
  "claimed"`. Only with the explicit opt-out
  `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` (or `=false`) does an unsigned
  write land `claimed`; any other value falls through to the required
  default. This flag governs only the unsigned-write disposition; a
  presented signature is always verified regardless.

This wire is identical across the three store surfaces (MCP
`memory_store`, this HTTP endpoint, and the CLI `--sign` path).
All three generic store surfaces reject namespaces whose trimmed value begins
with `_`: that prefix is reserved for substrate-owned funnels such as
`memory_notify` (`_messages/<target>`) and `memory_agent_register` (`_agents`).

- **201 Created** with `{ "id": "...", "tier": "mid", "namespace": "...", "title": "...", "agent_id": "..." }`.
- **202 Accepted** (governance pending) with `{ "status": "pending", "pending_id": "...", "action": "store" }`.
- **400** when `signature` is present but `created_at` is missing, not RFC 3339, or not the canonical storage-stable rendering (#3422).
- **403** with `{ "code": "ATTESTATION_FAILED" }` when a signature fails verification, or when an unsigned write is rejected under `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`.
- **400 / 403 / 500** per validation / governance / server error.

```bash
printf 'header = "X-API-Key: %s"\n' "$API_KEY" |
  curl -X POST https://127.0.0.1:9077/api/v1/memories --config - \
  -H "X-Agent-Id: alice" \
  -H "Content-Type: application/json" \
  -d '{"title":"Meeting notes","content":"Q2 roadmap","tier":"mid"}'
```

### `GET /api/v1/memories` — list

Query params: `namespace`, `tier`, `limit` (default 20, capped at
`max_page_size` — compiled default 1000), `offset`, `min_priority`,
`since`, `until`, `tags` (comma list), `agent_id`.

```json
{ "memories": [ … ], "count": 1 }
```

### `GET /api/v1/memories/{id}` — get

UUID or unique prefix. Returns memory + its links. `links` carries only the
edges whose FAR endpoint the caller may read (the same filter as
`GET /api/v1/links/{id}`): an edge to another agent's `scope=private` row, or
to a substrate namespace the request did not name, is dropped rather than
disclosing that row's id and relation (#3204).

```json
{
  "memory": { … },
  "links": [{"source_id":"…","target_id":"…","relation":"related_to","created_at":"…"}]
}
```

### `GET /api/v1/memories/{id}/lineage`

Walk the derivation lineage-DAG from `id` over the provenance subset
P = {`derived_from`, `reflects_on`, `derives_from`} (`handlers::get_lineage`,
#1859). Three-surface parity with `memory_lineage` and `ai-memory lineage`.
Requires `AI_MEMORY_LINEAGE_DAG` (compiled default on).

Query params: `direction` (`ancestors` default, or `descendants`),
`max_depth` (default = `LINEAGE_MAX_DEPTH` = 5).

```json
{
  "id": "…",
  "direction": "ancestors",
  "nodes": [
    { "id": "…", "cid": "b3:…", "relation": "derived_from", "depth": 1 }
  ],
  "count": 1
}
```

Tombstoned ancestors are included (a consolidated-away source is still
an ancestor). A root the caller cannot read and a root that does not
exist both answer **404** `{"error": "source memory not found", "id": …}`,
byte-identical on SQLite and PostgreSQL, so the route is not an existence
oracle ([#8994](https://github.com/alphaonedev/ai-memory-mcp/issues/8994);
before, SQLite answered 403 for an unreadable root and an empty 200 walk
for an absent one). An unknown `direction` is **400**.

### `PUT /api/v1/memories/{id}` — update

All fields optional. Tier never downgrades.

```json
{ "title": "New", "priority": 8, "tier": "long" }
```

- **200** on success, **409** on `(title, namespace)` collision, **404** on missing.
- The receipt carries `embed_status` and `embed_status_reason` only when a `title` or `content` change leaves the row with no vector (`embed_status` is `skipped` or `failed`; `embed_status_reason` is `embedding_failed`, `no embedder configured`, or the skip cause). When the new vector is stored, or the document did not change, both keys are absent, exactly as on create.
- A row the caller cannot read answers exactly like a missing id (**404**),
  on both backends; **403** `NOT_OWNER` is kept for a row the caller can read
  but does not own ([#8994](https://github.com/alphaonedev/ai-memory-mcp/issues/8994)).
  `DELETE /api/v1/memories/{id}` follows the same rule.

### `DELETE /api/v1/memories/{id}` — delete

`delete` means remove the row from the caller's view. Whether the substrate
RETAINS a copy is a retention policy, and it varies by namespace
([#3730](https://github.com/alphaonedev/ai-memory-mcp/issues/3730)):

- a message in the caller's agent inbox (`_inbox/<agent>`) is **archived**
  (`archive_reason = "delete"`, listed by `GET /api/v1/archive`, restorable via
  `POST /api/v1/archive/{id}/restore`) — the inbox is a queue the recipient
  drains by deleting what it has handled, and draining must not destroy the
  record of what the agent was told;
- every other row is **erased** (no archive copy). The earlier claim on this
  page that `archive_on_gc=true` archived before delete was wrong: that flag
  governs `gc` / `forget`, never this route. Archive-first deletion for every
  namespace is a separate decision (it changes erasure semantics for a caller
  who deletes in order to erase) and is tracked for v1.0.1.

The response says which happened, so a caller never has to consult this page
to know whether its data still exists:

- **200 OK** `{"deleted": true, "archived": true|false}` or **202** when
  governance is pending.

### `POST /api/v1/memories/bulk` — batch create

Body is a JSON array of `CreateMemory` objects, **≤ `max_page_size`**
items (compiled default **1000**; operator-tunable via
`[limits].max_page_size` / `AI_MEMORY_MAX_PAGE_SIZE`). Exceeding the cap
returns **400 Bad Request** with an error echoing the configured cap.

The response is a truthful per-row ledger (#2550/#2551/#2552/#2588/#2594):

```json
{
  "sent": 1000, "created": 996, "updated": 1, "deduped": 1, "rejected": 2,
  "errors": [
    { "index": 17, "code": "VALIDATION_FAILED", "field": "create",
      "error": "validation failed" },
    { "index": 402, "code": "QUOTA_EXCEEDED", "field": "quota",
      "error": "quota exceeded" }
  ],
  "deduped_rows": [ { "index": 88, "superseded_by": 401 } ],
  "pending": [],
  "warnings": []
}
```

`created + updated + deduped + rejected + pending.length === sent` is a
reconciliation identity a loader can assert on every batch.

| field | meaning |
|---|---|
| `created` | rows this call INSERTED |
| `updated` | rows it upserted onto an existing `(title, namespace)` |
| `deduped` | input rows whose content was superseded by a LATER row in the SAME batch — the row is NOT what you sent; `deduped_rows[]` gives the input indices |
| `rejected` | rows not persisted; `errors[]` carries `{index, code, field?, error}` |
| `pending` | rows queued for governance approval |
| `warnings` | post-commit replication problems; the rows ARE durable locally |

Optional `embed_status` / `embed_status_reason` appear only when vectorisation
degraded — the rows are stored but not yet semantically recallable.

**Status.** `200` only when every submitted row landed as its own distinct
row. `207 Multi-Status` on any partial application. `202 Accepted` when every
row is queued for approval. When NOTHING was persisted the status is the
dominant cause, with retryable causes winning: `429` (quota), `503`
(replication / backend), `500`, `403`, `409`, `400`. A batch that persisted
nothing is never `200`.
Postgres-backed daemons additionally carry `"pending": [ … ]` — the rows
a governance standard routed to approval instead of writing.

> **Callers MUST inspect `created` / `errors` / `pending` as well as the
> status.** [#2588](https://github.com/alphaonedev/ai-memory-mcp/issues/2588)
> **shipped** (`src/handlers/bulk/write.rs`): the status is the batch-level
> signal (`200` / `207` / `202` / dominant-cause `4xx`/`5xx`), and
> per-row failures still accumulate into `errors[]` rather than aborting
> the rest of the batch. A retry policy keyed only on `response.ok`
> will treat a `207` partial fill as delivered. Key success on
> `status === 200 && created === body.length && errors.length === 0`,
> and surface `errors[]` to the operator.
>
> A wholly quota-rejected batch is **`429`** with `created: 0` and one
> `errors[]` entry per row — not `200`. Mixed quota + success is
> **`207`**. The single-write `POST /api/v1/memories` still 429s the
> whole request on quota; bulk folds quota into the ledger.

## Recall + search

### `GET /api/v1/recall` and `POST /api/v1/recall`

Hybrid recall (FTS5 + semantic + blend).

**Recall is PURE.** It writes zero rows to `memories` — no access-count
bump, no TTL extension, no tier promotion, on any surface, on either
backend ([#1953](https://github.com/alphaonedev/ai-memory-mcp/issues/1953);
the `AI_MEMORY_RECALL_TOUCH_SYNC` opt-back-in was removed at v1.0.0). The
only write a recall performs is one row in the append-only
`recall_observations` ledger. That makes recall safe to retry and safe to
serve from a read replica.

The access ladders still exist — they are applied out of band by the
periodic **fold job** from unfolded ledger rows: access-count bump,
per-tier TTL floor extension and `last_accessed_at`. v1.0.0 Boids item 1
(vote `4d3ea1c5`) removed the mid→long promotion and the priority decade
ladder from the fold: tier changes only through `memory_promote`. **The fold job only runs inside `ai-memory
serve`** (its own 60 s loop, `AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS`, plus a
fold at the top of every GC tick). On an MCP-stdio or CLI-only topology
with no daemon, nothing folds until a GC chokepoint runs — so
`access_count`, `last_accessed_at` and tier promotion can lag arbitrarily
there. That is a freshness property of the derived ranking signal, not of
the memory text.

Query / body fields: `context` (required), `namespace`, `limit`
(default 10, max 50), `tags`, `since`, `until`, `as_agent`,
`budget_tokens`, `min_score` (v1.0.1 `#10741`, optional `f64`, default
omitted / `None` — inclusive relevance floor keeping only candidates
with final `score >= min_score` after reranking and `#518` session
recency boost, before `recall_observations` logging and response
rendering, on both SQLite and PostgreSQL 19.0; fail-closed validation
requires a finite number `>= 0.0` and rejects `NaN`, `±Inf`, negative
values, and `-0.0` with **400**
`{"error": "invalid min_score: min_score must be a finite number >= 0.0"}`;
finite values `> 1.0` are valid and yield an empty set or boosted
matches; omitting `min_score` preserves 100% backwards-compatible
`v1.0.0` behavior), `format` (`json` default | `toon` | `toon_compact` —
v0.7.0 #1579 B4; the TOON variants return `text/plain` rendered by the
same encoder the MCP tools use; `toon_compact` eliminates repeated JSON
keys and is mechanically held `< 65%` of JSON bytes on the pinned 5-memory
fixture in `crates/ai-memory-core/src/toon/tests.rs`; an unrecognised value is a 400).

```json
{
  "memories": [ { …, "score": 0.87 } ],
  "count": 5,
  "tokens_used": 234,
  "budget_tokens": 3000
}
```

```bash
curl -X POST https://127.0.0.1:9077/api/v1/recall \
  -H "Content-Type: application/json" \
  -d '{"context":"quarterly planning","limit":10,"min_score":0.5}'
```

**v0.8.0 §2.5 read-time attested-provenance decoration** ([#1709](https://github.com/alphaonedev/ai-memory-mcp/issues/1709)). Under verbose provenance (the MCP default; HTTP opts in), each recall row carries read-time-composed fields in addition to `score` — all decoration-only (the stored `confidence` ranking contribution is unchanged):

- `content_attestation` — **v1.0.0 ([#3548](https://github.com/alphaonedev/ai-memory-mcp/issues/3548))** — the row's OWN write attestation: a **verbatim pass-through of whatever the writer stamped** into the memory's top-level `metadata.attest_level`; absent stamp ⇒ `claimed` (the write path's insert-if-absent default). The field is written by TWO subsystems and its value set is CLOSED and owned by `identity::verify::ATTEST_LEVEL_MEMORY_STAMP_VALUES` (a writer cannot stamp an unlisted value; the set is pinned exactly and this list is bound to it by test):
  - `claimed` — an unsigned write (a bare `agent_id` assertion) — identity / store paths, federation-applied rows, import, CRDT merge;
  - `agent_attested` — a per-write Ed25519 signature verified against the AGENT's bound key — the same paths;
  - `self_signed` — an L4 `memory_capture_turn` with no host signature: the capture channel attests itself — `mcp::tools::capture_turn`;
  - `signed_by_peer` — an L4 capture whose HOST signature verified — `mcp::tools::capture_turn` (a host key is not the agent's key: kept distinct from `agent_attested` on purpose, and identical to the value on the turn's `signed_events` row and response envelope, #1414).
  Not this field: `operator_signed` is the governance rules table's column; `loader_observed` is `metadata.model_family_attest`; persona snapshots stamp the nested `metadata.persona.attest_level`. `content_attestation` and `link_attestation` remain different concepts (the memory's own write vs the strongest incident edge) even where two spellings coincide (`self_signed`); folding the L4 pair into one owned enum is [#3736](https://github.com/alphaonedev/ai-memory-mcp/issues/3736) (v1.0.1). A property of the memory itself.
- `link_attestation` — **v1.0.0 ([#3548](https://github.com/alphaonedev/ai-memory-mcp/issues/3548))** — the EDGE-derived attestation, composed from `confidence_source` + the strongest incident LINK attestation, in the LINK vocabulary (`signed_peer` > `curator_derived` > `self_signed` > `unsigned_caller`; `crate::models::link::AttestLevel`). A property of how the memory was reached, not of the memory. Distinct vocabulary from `content_attestation` by design.
- `provenance_tier` — **DEPRECATED alias of `link_attestation`, kept for one release (v1.0.0 → removed v1.0.1).** It was composed from `confidence_source` + the strongest incident link attestation and read like a property of the memory while actually being edge-derived; `content_attestation` / `link_attestation` name the two claims apart. Existing consumers keep working until the alias is removed.
- `confidence_tier` — **PROVENANCE-AWARE in v1.0.0** ([#3548](https://github.com/alphaonedev/ai-memory-mcp/issues/3548), [#10646](https://github.com/alphaonedev/ai-memory-mcp/issues/10646) `G-03a`): `Memory::confidence_tier(&self)` and `EFFECTIVE_CONFIDENCE_PG_SQL` threshold effective confidence (`>= 0.95` ⇒ `confirmed`, `>= 0.7` ⇒ `likely`, else `ambiguous`), while capping `confidence_source = 'default'` (or `NULL`) and bare `MemoryKind::Claim` rows without `prior_corroboration_count >= 1` to neutral `0.5` (never `confirmed`). The raw claim rides beside it as `confidence_value` (the stored number) and `confidence_source` (who/what produced it), and opt-in `[corroboration]` (`G-03b`) adds multi-writer / distinct-model `Asserted -> Corroborated -> Established` progression plus non-operator write caps (`confidence <= 0.75`, `priority <= 7`, `tier = "long" -> "mid"`).
- `confidence_value` — **v1.0.0 ([#3548](https://github.com/alphaonedev/ai-memory-mcp/issues/3548))** — the raw stored `confidence` number, surfaced explicitly beside `confidence_tier`.
- `freshness_state`, `latest_link_attest_level` — the existing v0.7.0 Gap-7 decoration.
- `scheduled_validity` (`valid` | `expiring` | `expired`) — present only when `AI_MEMORY_CONFIDENCE_DECAY` is enabled **and** the row has a validity anchor (`expires_at`, else `created_at` + tier TTL); recomputed deterministically against an hour-quantized "as-of" bucket (no exp-decay write). **v1.0.0 #2431** — when the row carries the #1834 claim-validity interval, that interval OVERRIDES the TTL anchor: the horizon is `min(anchor, valid_until)` and the window start is `max(created_at, valid_from)`, so a claim whose `valid_until` has closed reports `expired` (half-open `[valid_from, valid_until)` — a claim ending at T is not valid AT T) instead of the `valid` the TTL anchor alone used to assert. A row whose `valid_from` has NOT been reached yet OMITS the field entirely: the vocabulary describes life remaining and has no point meaning "not yet", so the substrate asserts nothing rather than something false. An unparsable bound fails closed to `expired`.

When a `confidence_tier` filter is requested, the response envelope adds a `meta` object reporting what the filter dropped, so `count: 0` is distinguishable from "no memory":

```json
{ "memories": [ … ], "count": 0,
  "meta": { "confidence_filtered_out": 4, "had_filtered_candidates": true } }
```

These fields are uniform across MCP `memory_recall`, HTTP recall, and `memory_session_start`.

`as_agent` is a scope position that only narrows reads on CLI recall/search,
MCP `memory_recall`/`memory_search`, and HTTP recall/search/KG query (#3499).
Caller/substrate admission runs first; team/unit/org scope then uses `as_agent`,
while private/inbox ownership always uses the enforced caller. `as_agent` never
selects the governance or recall-ledger identity. With no enforced caller,
supplying `as_agent` withholds private/inbox rows, including the named agent's
own inbox. Omitting both preserves the documented single-operator posture.
HTTP rejects an `as_agent` that differs from the header-resolved caller.
MCP `memory_list` and `memory_session_start` do not support `as_agent`; their
schemas and enforced-caller visibility remain unchanged.


### `GET /api/v1/search`

Read-only FTS5 keyword search. Same filter params as list, plus `q`
and `format` (`json` default | `toon` | `toon_compact` —
v0.7.0 #1579 B4, same semantics as recall above). `q` is required only
when `source_uri` is absent or blank; a nonempty `source_uri` supports
source-only lookup (#891). A request with both empty is `400
{"error": "query or source_uri is required"}`.

Text-query responses contain `results`, `count`, and `query`:

```json
{ "results": [ … ], "count": 3, "query": "urgent deadline" }
```

The SQLite source-only response contains `results`, `count`, and
`source_uri` instead of `query`.

> **Note (HTTP ↔ MCP parity):** The MCP `memory_recall`,
> `memory_search`, and `memory_list` tools accept the same optional
> `format` parameter (`json` | `toon` | `toon_compact`). As of v0.7.0
> (#1579 B4) the HTTP recall + search endpoints expose `format` too
> (HTTP defaults to `json` for backwards compat; MCP defaults to
> `toon_compact`). `GET /api/v1/memories` (list) is the one surface that
> does **not** accept `format` — `ListQuery` has no such field.
> The MCP `memory_recall` tool requires the `context` parameter — the
> `query` / `q` alias ladder is HTTP-only (#1606); an MCP call passing
> `query` is refused with "context is required". `context_tokens`
> (v0.6.0.0 contextual recall — recent conversation tokens biasing the
> query embedding at 70/30) is available on **both** transports: the
> `POST /api/v1/recall` body takes a JSON array, and the `GET` query
> string takes the comma-separated form `context_tokens=alpha,beta`
> (#1622).

## Lifecycle

### `POST /api/v1/memories/{id}/promote`

Bump to long tier. 200 / 202 / 404.

### `POST /api/v1/forget`

```json
{ "namespace": "scratch", "pattern": "deprecated", "tier": "short" }
```

At least one filter required. **Admin-gated**. Returns `{"deleted": N}`.

### `POST /api/v1/consolidate`

```json
{
  "ids": ["id1","id2","id3"],
  "title": "Summary",
  "summary": "Merged content",
  "namespace": "global",
  "tier": "long"
}
```

201 with `{"id":"consolidated-uuid","consolidated":3}`.

### `POST /api/v1/gc`

Immediate garbage collection. Empty body. **Admin-gated**. Returns
`{"expired_deleted":N}`.

## Links

### `POST /api/v1/links`

```json
{ "source_id": "abc", "target_id": "def", "relation": "supersedes" }
```

A source the caller cannot read answers exactly like an absent source:
**404** `{"error": "source memory not found", "source_id": …}` on both
backends, before any target or ownership check, and nothing is written
([#8994](https://github.com/alphaonedev/ai-memory-mcp/issues/8994)).
A target in a substrate namespace the caller cannot read answers exactly
like a target id that names no row: **404** `{"error": "not found"}` on
both backends, and nothing is written (before, SQLite answered **403**
`caller cannot see the link target` for the hidden target and **500** for
the absent one) ([#8994](https://github.com/alphaonedev/ai-memory-mcp/issues/8994)).

Relations (nine at v0.8.0; was six at v0.7.0, four at v0.6.x): `related_to`, `supersedes`, `contradicts`, `derived_from`, `reflects_on` (recursive-learning Task 1/8), `derives_from` (WT-1-A atomisation — atom row → parent memory), `decomposes_into`, `depends_on`, `advances` (the last three are the v0.8.0 Pillar-2 typed-cognition Goal/Plan/Step relations, #1709). Canonical enum in `src/models/link.rs::MemoryLinkRelation` (`COUNT = 9`).

### `GET /api/v1/links/{id}`

Returns inbound + outbound links for a memory under `{"links": [...]}`.

Each row is the graph-view projection — **eight columns**, exactly what
`db::get_links` selects ([#860](https://github.com/alphaonedev/ai-memory-mcp/issues/860)):

| Field | Notes |
|---|---|
| `source_id`, `target_id` | the edge endpoints |
| `relation` | one of the nine typed relations above |
| `created_at` | RFC3339 |
| `valid_from`, `valid_until` | v0.7 temporal validity; omitted when null |
| `observed_by` | the `agent_id` asserting the edge; omitted when null |
| `attest_level` | `"unsigned"` \| `"self_signed"` \| `"peer_attested"`; omitted when null |

**`signature` is deliberately NOT surfaced here**, and `signed_at` does
not exist — there is no such column on `memory_links` (the row's time
fields are `created_at` / `valid_from` / `valid_until`).

Withholding the signature is a design decision, not an omission: this is
a read-only graph view, and the verification surface is owned by
**`memory_verify`** — over HTTP, `POST /api/v1/links/verify` (next
section). `GET /api/v1/links/{id}` will never carry the bytes to verify
against.

### `DELETE /api/v1/links`

Same JSON body shape as POST (`source_id`/`from`, `target_id`/`to`,
`relation`/`rel_type`). Unknown fields → **400**
`{"error":"unknown_field","fields":[…]}`. `relation` must be one of the
nine closed-taxonomy values (the shared `validate_link_triple` check);
the delete itself matches on the `(source_id, target_id)` pair **only**
and removes every relation between that pair (`MemoryStore::delete_link`).

```json
{ "source_id": "abc", "target_id": "def", "relation": "related_to" }
```

Response: `{"deleted": true}` when at least one row was removed,
`{"deleted": false}` when the caller may sever the pair but it had no
edge. When the caller can read neither endpoint (absent or not visible)
the answer is **404** `{"error": "not found"}` and nothing is written,
byte-identical for a private pair and a pair of ids that name no rows, on
both backends ([#8994](https://github.com/alphaonedev/ai-memory-mcp/issues/8994),
[#9043](https://github.com/alphaonedev/ai-memory-mcp/issues/9043); before,
a missing source answered `200 {"deleted": false}` and PostgreSQL let an
unreadable source fall through to the delete). **403** when the caller
can read an endpoint but owns neither. Never a count — `deleted` is a **bool**.

### `POST /api/v1/links/verify`

Ed25519 link verification. Identify the row by `(source_id, target_id)`
or by `link_id` (at least one of `source_id` / `link_id` is required).

```json
{
  "source_id": "abc",
  "target_id": "def",
  "verification_nonce": "uuid-v4"
}
```

Response: `{verified, attest_level, signature_present, observed_by,
source_id, target_id, relation, findings}`. Missing identifier → **400**.
When `[verify] require_nonce = true`, a missing `verification_nonce` is
**400**; otherwise a deprecation WARN is logged and verify proceeds. A
replayed `(canonical_link_id, nonce)` tuple is **409**.

## Knowledge Graph + taxonomy (v0.6.3)

These endpoints operate on the temporal-validity knowledge graph
(`memory_links` with `valid_from` / `valid_until` / `observed_by`
columns added in schema v15) and the namespace taxonomy. See
`docs/MIGRATION-v0.6.2-to-v0.6.3.md` for the schema changes and
`docs/USER_GUIDE.md` for the matching MCP tools.

### `GET /api/v1/taxonomy`

Walk live (non-expired) memories grouped by namespace into a
hierarchical tree. **Admin-gated** (#945).

Query params: `prefix` (optional, restricts walk; `root` is an accepted
alias — `prefix` wins when both are supplied), `depth` (max 8 =
`MAX_NAMESPACE_DEPTH`, default 8), `limit` (1-10000, default 1000).

```json
{
  "tree": [
    { "namespace": "alphaone", "count": 0, "subtree_count": 47, "children": [...] }
  ],
  "total_count": 47,
  "truncated": false
}
```

### `POST /api/v1/check_duplicate`

Embedding cosine-similarity duplicate detection.

```json
{
  "title": "Project uses PostgreSQL 15",
  "content": "The main database is PostgreSQL 15 with pgvector for embeddings.",
  "namespace": "my-app",
  "threshold": 0.85
}
```

Response:

```json
{
  "is_duplicate": true,
  "threshold": 0.85,
  "nearest": { "id": "...", "title": "...", "namespace": "...", "similarity": 0.92 },
  "suggested_merge": "...",
  "candidates_scanned": 412
}
```

`threshold` is clamped to a 0.5 floor. Requires the `semantic` feature
tier or higher — without an embedder the endpoint returns **503**
(Service Unavailable); threshold mismatches return `200` with
`is_duplicate: false`.

### `POST /api/v1/entities`

Register an entity-as-typed-memory. Idempotent on
`(canonical_name, namespace)`.

```json
{
  "canonical_name": "PostgreSQL",
  "namespace": "my-app",
  "aliases": ["pg", "postgres"],
  "metadata": {}
}
```

There is **no `entity_type` field**. The stored memory's kind is always
`entity` (`metadata.kind` is overwritten). Extra JSON keys are ignored
by serde (this body is not `deny_unknown_fields`); they are not
validated. Blank aliases are skipped; duplicates collapse.

Response: `{"entity_id":"ent-...","canonical_name":"PostgreSQL","namespace":"my-app","aliases":["pg","postgres","PostgreSQL"],"created":true}`.

Returns `409` if a non-entity memory with the same
`(title, namespace)` exists.

**Owner semantics (#8497).** The entity is owned by the verified caller:
the `X-Agent-Id` header, or the anonymous fallback when the header is
absent. The owner is stamped into `metadata.agent_id` on both backends
(sqlite and postgres) and always replaces an inline value. A body
`agent_id` that differs from the header, or an inline
`metadata.agent_id` that differs from the verified owner, is refused with
**403** `{"code":"AGENT_ID_MISMATCH","error":...}` and an `outcome: deny`
audit row; no entity row is written. The MCP tool `memory_entity_register`
applies the same rule against the process principal (`AI_MEMORY_AGENT_ID`):
an `agent_id` argument or inline `metadata.agent_id` that differs from it
is refused with a mismatch error and an audit row.

### `GET /api/v1/entities/by_alias`

Resolve an alias to its canonical entity.

Query params: `alias` (required), `namespace` (optional; without it,
picks the most-recently-created match across namespaces).

```json
{
  "found": true,
  "entity_id": "ent-...",
  "canonical_name": "PostgreSQL",
  "namespace": "my-app",
  "aliases": ["pg", "postgres", "PostgreSQL"]
}
```

`found: false` (and null fields) when the alias resolves to nothing.

### `GET /api/v1/kg/timeline`

Ordered timeline of links anchored at a source. Skips links with NULL
`valid_from`.

Query params: `source_id` (required), `since` / `until` (RFC 3339,
optional), `limit` (1-1000, default 200).

```json
{
  "source_id": "...",
  "events": [
    { "target_id": "...", "relation": "depends_on", "valid_from": "...", "valid_until": null, "observed_by": "..." }
  ],
  "count": 1
}
```

A source that does not exist, and a source the caller cannot read and is
not admitted to, both answer **404** `{"found": false, "source_id": …,
"error": "source memory not found"}` on both backends; a source the caller
can read but does not own keeps **403**
([#8994](https://github.com/alphaonedev/ai-memory-mcp/issues/8994)).

### `POST /api/v1/kg/invalidate`

Mark a link superseded by setting `valid_until`. **Does NOT delete**
the link — historical queries pinned to `valid_at < now` still see
it. Idempotent. A source the caller cannot read answers the same
not-found body as an absent source on both backends; **403** is kept for a
readable source the caller does not own
([#8994](https://github.com/alphaonedev/ai-memory-mcp/issues/8994)).
An agent the source row is addressed to (`target_agent_id`, or its
`_inbox/<agent>` namespace) keeps the right to invalidate the row's edges
even where it cannot read the row on SQLite; on PostgreSQL such a row in a
team, unit or org subtree outside the caller's ancestry answers the
not-found body, as before this change.

```json
{
  "source_id": "...",
  "target_id": "...",
  "relation": "depends_on",
  "valid_until": "2026-04-26T03:00:00Z"
}
```

Response: `{"found":true,"valid_until":"...","previous_valid_until":null}`.

> **Federation:** invalidations apply locally and propagate
> asynchronously via the sync-daemon — they are NOT quorum-broadcast.

### `POST /api/v1/kg/query`

Recursive-CTE traversal of the temporal knowledge graph rooted at a
source memory.

Optional `namespace` selects target rows by exact namespace after traversal;
substrate targets require an explicitly requested substrate namespace.
Optional `as_agent` applies the same caller-then-scope narrowing rule described
above, on SQLite and native PostgreSQL/AGE. Neither parameter changes reachability.


```json
{
  "source_id": "...",
  "max_depth": 3,
  "valid_at": "2026-04-26T00:00:00Z",
  "allowed_agents": ["ai:claude-code@host:pid-12345"],
  "limit": 200
}
```

Constraints: `max_depth` defaults to **1** when omitted and must be in
1..=5 (`KG_QUERY_MAX_SUPPORTED_DEPTH`; depth 0 errors,
depth > 5 errors). `allowed_agents: []` (empty array) returns zero
rows; omit the field to skip the agent filter entirely.

Response:

```json
{
  "source_id": "...",
  "max_depth": 3,
  "memories": [
    {
      "target_id": "...",
      "title": "...",
      "target_namespace": "my-app",
      "relation": "depends_on",
      "valid_from": "...",
      "valid_until": null,
      "observed_by": "...",
      "depth": 1,
      "path": "src->tgt"
    }
  ],
  "paths": ["src->tgt->..."],
  "count": 1
}
```

Ordering, per backend, always applied before the row cap:

- SQLite: `depth ASC, COALESCE(valid_from, link_created_at) ASC,
  link_created_at ASC`, then the deterministic tie-break `target_id ASC,
  relation ASC, path ASC` (byte order).
- PostgreSQL (recursive CTE and AGE): the total key `depth ASC, target_id ASC,
  relation ASC, path ASC` (byte order; `memory_links` has no link id, its
  key is `(source_id, target_id, relation)`).

`valid_until` is returned in the canonical `Z` form on every backend.

### `POST /api/v1/kg/find_paths`

Enumerate paths between two memories. Relational recursive-CTE (bounded
BFS) on **both** SQLite and Postgres — including when Apache AGE is
installed (`KgBackend::Age`). `find_paths` is not an AGE Cypher walk
(#2582 / #3297). `POST /api/v1/find_paths` is a registered alias of this route
(#934 — legacy callers). Body fields `from_id` / `to_id` are accepted as
aliases of `source_id` / `target_id`.

```json
{ "source_id": "abc", "target_id": "def", "max_depth": 4, "max_results": 10 }
```

`max_depth` defaults to **4** (`FIND_PATHS_DEFAULT_DEPTH`); `max_results`
defaults to **10**. Response:

```json
{
  "paths": [["abc", "mid", "def"]],
  "count": 1,
  "source_id": "abc",
  "target_id": "def"
}
```

Each inner array is the chain of memory ids from source to target,
inclusive. Paths that walk through a `scope=private` memory the caller
cannot see are dropped (#910). Over-budget walks return **400**
`TRAVERSAL_BUDGET_EXCEEDED` (or **422** when the adapter rejects
`max_depth`). Invalid ids → **400**.

## Namespaces

### `GET /api/v1/namespaces`

Lists namespaces with live-memory counts (**admin-gated**, #945). With
`?namespace=<ns>` the same route instead fetches that namespace's
standard (query-string twin of the `{ns}/standard` path form below).

Query (list form only): `limit` (default **50**, max **1000**), `offset`
(default **0**), `prefix` (hierarchical: exact match or `prefix/…`
descendants; invalid namespace → **400**). Both backends emit
`{namespace, count}` objects (not a string list). `total` is the
pre-page matching cardinality.

```json
{
  "namespaces": [{"namespace":"global","count":50},{"namespace":"project-x","count":30}],
  "total": 2,
  "limit": 50,
  "offset": 0,
  "truncated": false
}
```

### `POST /api/v1/namespaces` — set namespace standard (collection form)

S34 collection write. The namespace is taken from the **JSON body**
(`namespace`, or nested `standard.namespace` — S34 nests the payload).
Query-string `?namespace=` is **not read on POST** (#3416): a body that
omits `namespace` is **400** even when the URL carries `?namespace=…`.
Use this collection form **or** the path form below; they share
`set_namespace_standard_inner`.

Body: `{ "namespace": "<ns>", "id": "<optional-memory-id>", "parent": "<optional-parent-namespace>", "governance": { … } }`.
`governance` accepts `write` / `promote` / `delete` (each `any` |
`registered` | `owner` | `approve`), `approver` (ApproverType), and
`inherit` (boolean, default `true`). Equivalent MCP tool:
`memory_namespace_set_standard` (`src/mcp/tools/namespace.rs`).

### `DELETE /api/v1/namespaces` — clear namespace standard (collection form)

S35 collection clear. Unlike POST, DELETE **does** take
`?namespace=<ns>` (required; omitting it is **400**). Path-form twin
below.

### `GET /api/v1/namespaces/{ns}/standard` — get namespace standard

Query: `inherit` (boolean, default `false`). When `true`, returns the
full N-level resolved chain (global `*` → ancestors → namespace) instead
of the single namespace's standard.

```json
{ "namespace": "engineering/auth", "standards": [ … ], "chain": ["*","engineering","engineering/auth"], "count": 3 }
```

With `inherit=false`, the response contains the bound standard's `title`,
`content`, `priority`, and complete `governance` object on every backend.

Returns 200 with `count: 0` and an empty `standards` array when no
standard is set. Equivalent MCP tool: `memory_namespace_get_standard`
(`src/mcp/tools/namespace.rs`).

### `POST /api/v1/namespaces/{ns}/standard` — set namespace standard

Body: `{ "id": "<memory-id>", "parent": "<optional-parent-namespace>", "governance": { … } }`.
`governance` accepts `write` / `promote` / `delete` (each `any` |
`registered` | `owner` | `approve`), `approver` (ApproverType), and
`inherit` (boolean, default `true`). Equivalent MCP tool:
`memory_namespace_set_standard` (`src/mcp/tools/namespace.rs`).

### `DELETE /api/v1/namespaces/{ns}/standard` — clear namespace standard

Removes the namespace's pinned standard (the standard memory itself is
not deleted; only the `namespace_meta.standard_id` link). Equivalent
MCP tool: `memory_namespace_clear_standard` (`src/mcp/tools/namespace.rs`).

## Archive

### `GET /api/v1/archive` — list archived memories

**Admin-gated** (#943). Query: `namespace`, `limit` (default 50,
clamped 1-1000; `limit=0` → 400), `offset`.

```json
{ "archived": [ … ], "count": 24 }
```

Each archived row uses the live-memory field types; in particular, `tags` is a
JSON array (never a JSON-encoded string).

Equivalent MCP tool: `memory_archive_list` (`src/mcp/tools/archive.rs`).
A `POST /api/v1/archive` form also exists (archive an explicit list of
memory ids; `≤ 1000` ids per request).

### `POST /api/v1/archive/{id}/restore` — restore archived memory

Path param: `id` (archived memory id). On success the row is removed
from `archived_memories` and re-inserted into `memories` with
`original_tier` and `original_expires_at` re-applied where present.
Equivalent MCP tool: `memory_archive_restore` (`src/mcp/tools/archive.rs`).

### `DELETE /api/v1/archive?older_than_days=30` — purge archived memories

Query: `older_than_days` (optional, `1..=36500`). A zero, negative or
over-cap value is refused with 400 and the reason (for example
`older_than_days must be at least 1 day (got 0)`) and deletes nothing
(#9945). Without the query param, all archived rows are eligible. Returns `{"purged": N}`. Equivalent MCP
tool: `memory_archive_purge` (`src/mcp/tools/archive.rs`).

### `GET /api/v1/archive/stats` — archive counters

**Admin-gated** (#943).

```json
{ "archived_total": 24, "by_namespace": [{"namespace":"global","count":18}, … ] }
```

Equivalent MCP tool: `memory_archive_stats` (`src/mcp/tools/archive.rs`).

## Agents + governance

### `POST /api/v1/agents`

```json
{ "agent_id": "alice", "agent_type": "human", "capabilities": ["read","write"] }
```

`agent_type` accepts `human`, `system`, or any `ai:<name>` form
(`ai:claude-opus-4.7`, `ai:gpt-5`, etc.).

### `GET /api/v1/agents`

**Admin-gated** (#946). Returns `{"agents":[…],"count":N}`.

### `GET /api/v1/pending` — list pending governance actions

Query: `status=pending|approved|rejected`, `limit` (default 100, max 1000).

```json
{ "pending": [ { "id": "…", "action_type": "store", "namespace": "…", "status": "pending", "approvals": [ … ] } ], "count": 3 }
```

Equivalent MCP tool: `memory_pending_list` (`src/mcp/tools/pending.rs`).

### `POST /api/v1/pending/{id}/approve` — approve pending action

Path param: `id`. Stamps `decided_by` with the caller's `X-Agent-Id`.
K10 HMAC-gated with signature layout version 2 (#8495): the signature covers
`<ts>.POST.<n>:<id>@<m>:<X-Agent-Id>.<body>`, where `<n>` and `<m>` are the
decimal byte lengths of `<id>` and `<X-Agent-Id>` (#8546), so the approver is
inside the signed bytes and no other split of the subject reads as a different
approver; a non-empty body that is not JSON is refused **400** before the
signature is checked; a layout 1 signature (subject `<id>` alone) is refused **401**
`{"error":"legacy_unbound_approver","signature_layout_version":2}`. Under
`identity_mode = enforce` a caller whose `X-Agent-Id` is not bound to its
credential gets **403**: with a per-agent api-key whose bound agent differs from
`X-Agent-Id` the transport middleware refuses first with
`identity_binding_mismatch`; with the shared api-key (no per-agent binding) the
authority-layer funnel refuses with `attested_identity_required` before the
decide handler runs (#9341; the decide gate keeps the same refusal, #8549).
200 if consensus reached (and the governed action is executed). 202 if
still collecting approvers. Equivalent MCP tool: `memory_pending_approve`
(`src/mcp/tools/pending.rs`).

### `POST /api/v1/pending/{id}/reject` — reject pending action

Path param: `id`. Returns `{"rejected":true,"id":"…","decided_by":"alice"}`.
Signed and identity-gated exactly like approve (layout version 2, #8495).
Equivalent MCP tool: `memory_pending_reject` (`src/mcp/tools/pending.rs`).

**Approver-gated (#3448).** Rejecting is a governance decision, so it requires
the *same* approver eligibility as approving: on this multi-tenant surface the
`X-Agent-Id` decider must be a **registered** agent and must **not** be the
action's requester, and under an `approver = "agent:<id>"` namespace policy it
must be that designated approver. An ineligible caller gets **403**
`{"error":"reject refused: …"}` and the pending row is left untouched
(`status` stays `pending`, no `decided_by`); an absent or already-decided id
still returns **404**. The same gate applies to the `deny` decision of
`POST /api/v1/approvals/{pending_id}` and to `ai-memory pending reject` (which
keeps the single-operator `AI_MEMORY_AGENT_ID` opt-in posture, so a lone
operator is never locked out of their own queue).

## Sync / federation

### `POST /api/v1/sync/push`

Peer-to-peer push with timestamp-aware merge.

```json
{
  "sender_agent_id": "peer-remote-1",
  "memories": [ { … up to max_page_size (default 1000) … } ],
  "dry_run": false
}
```

Response includes `applied`, `noop`, `skipped`, `receiver_agent_id`,
`receiver_clock`, `merge_barrier_dropped`, and `attestation_rejections`.
`merge_barrier_dropped` counts rows the receiver merge barrier dropped
(target tombstoned, archived, quarantined or contaminated; nothing written).
They are not part of `applied` or `skipped`, the sender acknowledges them,
and they move `ai_memory_fed_merge_barrier_dropped_total{barrier}` (#9147).
`attestation_rejections` is an array of
`{memory_id, cause}` for refused memory attestations on both backends (#3502),
where `cause` is one of `unenrolled_author_strict`,
`no_eligible_key_at_created_at`, `missing_signature` or `forged_or_malformed`.
HTTP 200 can represent a partially applied batch: inspect these refusals and
`skipped` before acknowledging replication. Refused rows also emit receiver
WARNs. The rejection array survives a later quota refusal (HTTP 429).
See [historical key eligibility and rejection causes](attestation.md#historical-key-eligibility-on-federation-receive-3502).

**Federation headers (v0.7.0 secure defaults).** Under
`AI_MEMORY_FED_REQUIRE_SIG=1` (default, #791) the request must carry an
Ed25519 `X-Memory-Sig` over the body, attributed via `X-Peer-Id` to an
enrolled peer key; under `AI_MEMORY_FED_REQUIRE_NONCE=1` (default,
#922) a fresh per-message `X-Memory-Nonce` is also required (the
signature binds `body || 0x00 || nonce`), so byte-replays produce
`401 x_memory_nonce_replay`. `GET /api/v1/sync/since` enforces the same
signed-message gate over canonical GET bytes
(`method || path || query`, #1031).

### `GET /api/v1/sync/since`

Query: `since` (RFC3339, optional), `limit` (default 500, max 10000),
`peer` (optional; the peer id whose sync clock this pull records),
`after_seq` (decimal integer `>= 0`, optional; v1.0.0 #9082).

```json
{ "count": 5, "limit": 500, "memories": [ … ] }
```

**Sync clock (#9596).** Only an authenticated pull records a durable
`sync_state` clock row. The pull is authenticated when `X-Memory-Sig`
verified against the enrolled key of the asserted `X-Peer-Id`, or when the
mTLS client certificate is bound to exactly that id. The row is keyed
`(peer, peer)` on that authenticated id, and only when `?peer=` names it. A
pull with no authenticated peer (signature not required, the
unenrolled-peer rollout arm, no `X-Peer-Id`, or a certificate bound to
another id or to none) is still served and records nothing. An absent
`X-Agent-Id`, or one with an empty value (treated as absent, #9656), is not
compared: an authenticated pull without it still records its own
`(peer, peer)` row, and an unauthenticated pull is served and records
nothing.

Refusals specific to this route:

- `403` when an authenticated pull sends `?peer=` and its `?peer=` or
  `X-Agent-Id` names anyone other than the authenticated peer:

  ```json
  { "error": "sync_since_peer_mismatch", "authenticated_peer": "<id>", "note": "…" }
  ```

- `400` when `X-Agent-Id` cannot be read as one value (#9665): `reason` is
  `repeated` (the header was sent more than once) or `not_visible_ascii`:

  ```json
  { "error": "sync_since_agent_id_unreadable", "reason": "repeated", "note": "…" }
  ```

A failed clock write is logged at WARN and the pull is still served.

**Sequence walk (`after_seq`, #9082).** Every row carries `sync_seq`, a
number the SERVING node assigns from a one-row counter on insert and on a
real change of a replicated column (never from the row's own
`updated_at`). With `after_seq` present the server filters by `sync_seq`
only, so a row that arrived with an old or far-future `updated_at` is still
served. The body then also carries `after_seq` (the value the walk started
from: the sent value, or `0` after this node's numbering was reset),
`next_seq` (the highest `sync_seq` the page examined before the namespace and
visibility filters; an empty page echoes `after_seq`), `seq_epoch` (an opaque
id of this node's numbering, regenerated on restore and re-init) and
`next_since: null`. A puller stores `next_seq` with `seq_epoch` per peer in
`sync_pull_seq` and restarts at `0` when the epoch changes. A malformed
`after_seq` is refused with `400` and the exact text
`invalid `after_seq` parameter — expected a decimal integer >= 0`. Without
`after_seq` (or against a node built before v107, which answers without
`next_seq`) the timestamp `since` path is unchanged. Hard deletes are not
carried on either path.

## Import / export

### `GET /api/v1/export`

**Admin-gated, bounded (v1.0.0 #3288).** Two modes:

- **Unpaged** (no query parameters): returns
  `{"memories":[…],"links":[…],"count":N,"exported_at":"…"}` for the whole
  corpus, but only while the corpus fits the page ceiling
  (`AI_MEMORY_MAX_PAGE_SIZE`, default 1000). A larger corpus is **refused**
  with `413 {"code":"EXPORT_PAGING_REQUIRED","max_rows":N}`. It is never
  truncated, because a client written before paging would keep a partial
  body as a complete backup.
- **Paged** (`?limit=N`, then `?limit=N&cursor=<next_cursor>`): each response
  carries at most `N` memories (`1 <= N <= AI_MEMORY_MAX_PAGE_SIZE`) and the
  graph edges that page owns, plus `next_cursor` (`null` on the last page).
  The cursor is opaque. An edge appears exactly once, on the page carrying
  the later of its two endpoints, so importing the pages in order through
  `POST /api/v1/import` (1000 memories per call) never references a memory
  that is not yet imported.

Every body also carries `withheld` (the counts of live rows it does not
carry: `withheld` forbidden-class drops with `withheld_by_class`,
`quarantined`, `undecryptable`, plus the reported `tombstoned`, `expired`,
`redacted` and `dangling_links_withheld` — that last key is the "withheld
edges" count the acceptance names; the SDK sums it under that name) and
`partial` (`true` when a forbidden-class, quarantined or undecryptable row was
withheld). In paged mode the counts are per page: sum them, and OR `partial`,
across the walk. Refusals: `400 EXPORT_LIMIT_OUT_OF_RANGE` (with `max`) and
`400 EXPORT_CURSOR_INVALID`. The Python SDK's `export_pages()` performs the
walk.

**Sealed rows refuse the export (#10028, #10033).** No export body has a
field for a row's at-rest envelope (`encrypted_envelope`), so a row that is
sealed at rest is never exported as plaintext and never silently skipped:
the export answers `409 {"code":"SEALED_EXPORT_REFUSED","error":…}` on
both backends, naming the table, the count and the least sealed id (never
content). A paged walk refuses on its first page when the scope holds a
sealed row at that time. A row sealed later refuses on the page that reads
it, after earlier pages were delivered, so a client discards a walk that
ends in `SEALED_EXPORT_REFUSED`. Move an encrypted store with `backup` /
`restore`. The CLI
`export` and `export --full` refuse the same way and write nothing.

**Namespace scope (`?namespace=<ns>`, #3427).** Restricts the export — the
unpaged body and every page — to one namespace, as a `WHERE` predicate on the
same ordered query (never a post-filter, so the page bound holds and the
`withheld` counts are scoped too). The scope is pinned in the cursor: a
cursor minted under one scope presented with another is refused
(`400 EXPORT_CURSOR_INVALID`). Every body echoes the scope that was applied
as `namespace` (`null` = whole corpus), so the operator holding the file can
see it without trusting the request. An edge whose other endpoint lies
outside the scope is not carried and is counted in
`dangling_links_withheld`. Any query parameter the export does not know is
refused with `400` naming it — a parameter that claims to bound an egress and
does not is worse than no parameter, so nothing is silently ignored. A
malformed namespace is `400 VALIDATION_FAILED`.

**Consistency (`"snapshot": false`, #3288 amended acceptance).** A paged walk
is a **live keyset scan**, not a snapshot, and every body says so. Rows that
sort *after* the cursor are visited exactly once even when inserted during
the walk. A row inserted during the walk whose `(created_at, id)` sorts
*before* the cursor is **not** visited — a federated receive keeps the peer's
`created_at`, so a backdated insert is not hypothetical on a federating node;
take the export when the node is quiet, or re-walk. The cursor pins the expiry
cutoff `as_of` of the walk's first page; a walk continued with an old cursor
therefore still exports rows that expired after that cutoff and have not yet
been collected (consistent-walk behaviour, admin-only). Keyset order assumes
the storage-stable `created_at` rendering every local writer uses
(`+00:00`, UTC); a row carrying a different offset rendering would sort by
its text, not its instant.

### `POST /api/v1/import`

**Admin-gated.** Body matches export shape. `≤ 1000` memories per call
(compiled `MAX_BULK_SIZE`). Returns `{"imported":N,"errors":[…]}`.
Preserves original `metadata.agent_id` into
`metadata.imported_from_agent_id`.

## Webhooks (v0.6.0.0)

Three endpoints under `/api/v1/subscriptions` — create them via MCP
tools or the REST surface. Dispatch is SSRF-hardened (rejects
private-range IPs) and `https://`-only, loopback included (#3705); a
receiver behind a private PKI is trusted through the config key
`[subscriptions] ca_cert = "<PEM>"` (added to the public roots at boot).

Every write surface emits the same events (v1.0.0 #3403): the MCP tools,
the HTTP handlers, and the `ai-memory` CLI write verbs (`store`,
`delete`, `promote`, `link`, `resolve`, `consolidate`) all dispatch
through one shared funnel (`src/write_events.rs`), so the event stream is
a complete record of writes regardless of which surface made them. Before
#3403 no CLI verb dispatched anything, and subscribers were silently
blind to CLI-originated writes. Delivery is fire-and-forget, so a one-shot
CLI invocation drains the fan-out before exiting (the daemon drains at
shutdown too). If that drain hits its 30 s budget the write is still
durable, and what happens to each delivery depends on whether its worker
had started (#3979):

- **Started** (holding a dispatch slot): it has a `subscription_events`
  audit row, written before the first send, so
  `memory_subscription_replay` re-delivers it.
- **Not started** (queued behind `AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY`,
  default 32, or behind the blocking pool): it has no audit row. The drain
  records it to `subscription_dlq` with `last_error = "shutdown_unstarted"`
  (visible in `memory_subscription_dlq_list`) and it is never sent late.
  If that DLQ write fails (for example the per-subscription DLQ cap), the
  delivery is logged at ERROR and lost.

The shutdown WARN reports all three counts. **A crash is not covered.**
SIGKILL, an OOM kill or an abort before the drain loses every delivery
that had not started, because until its worker runs a delivery exists only
in memory (admission-time persistence is tracked in #3980). The event
stream therefore records every write that
*dispatched*, not every delivery a subscriber will receive.

### `POST /api/v1/subscriptions` — register webhook

Body: `{ "url": "https://…", "events": "memory_store,memory_delete", "secret": "<shared-secret>", "namespace_filter": "…", "agent_filter": "…" }`.
`url` must be `https://` (an `http://` target is refused at create and at
dispatch, loopback included — #3705); a private-PKI receiver needs
`[subscriptions] ca_cert` in `config.toml`.
`events` is a **comma-separated string** (default `"*"`). Canonical
event types (`WEBHOOK_EVENT_TYPES` in `src/subscriptions.rs`):
`memory_store`, `memory_promote`, `memory_delete`,
`memory_link_created`, `memory_link_invalidated`,
`memory_consolidated`, `approval_requested`. Stores `secret` as a
SHA-256 hash; dispatched events carry an
`X-AI-Memory-Signature: sha256=<hex>` HMAC header. Returns the new
subscription `id`. Equivalent MCP tool: `memory_subscribe`
(`src/mcp/tools/subscribe.rs`).

### `DELETE /api/v1/subscriptions?id=<id>` — unregister webhook

Returns `{"deleted": true}`. Equivalent MCP tool: `memory_unsubscribe`
(`src/mcp/tools/subscribe.rs`).

### `GET /api/v1/subscriptions` — list subscriptions

Returns `{"subscriptions":[…],"count":N}`. Each entry includes `url`,
`events`, `created_at`, `dispatch_count`, `failure_count`. Equivalent
MCP tool: `memory_list_subscriptions` (`src/mcp/tools/subscribe.rs`).

## Federation (v0.7, opt-in via `--quorum-writes`)

When `ai-memory serve --quorum-writes N --quorum-peers URL,URL,…` is
set, every write fans out to peers and returns **only** once W-1 peer
acks land within `--quorum-timeout-ms`.

- **201** + `{"quorum_acks": W}` when quorum is met.
- **202 Accepted** + `{"quorum_met":false,"acks":X,"needed":Y,"reason":"unreachable|timeout|id_drift","durability":"local"}` when the local write committed but quorum was not met (v0.8.1 W3 / gap G12).

The local write is durably committed and **never** rolled back, so an
under-replicated write is reported as a **`202 Accepted`**, not a `5xx`
(the pre-v0.8.1 `503` + `Retry-After: 2` misreported a locally-durable
write as a service failure). The replication state is carried in the
body; the sync-daemon's eventual-consistency loop + the federation
push-DLQ converge peers afterwards (per `ADR-0001`), so there is no
client retry to perform. A genuine **local** write failure still
returns the appropriate error status.

## Curl recipes

Health:

```bash
curl https://127.0.0.1:9077/api/v1/health
```

Store a memory:

```bash
curl -X POST -H "Content-Type: application/json" \
  https://127.0.0.1:9077/api/v1/memories \
  -d '{"title":"hi","content":"there","tier":"mid"}'
```

Recall:

```bash
curl -X POST -H "Content-Type: application/json" \
  https://127.0.0.1:9077/api/v1/recall \
  -d '{"context":"what did I store","limit":5}'
```

Incremental sync pull since a timestamp:

```bash
curl 'https://127.0.0.1:9077/api/v1/sync/since?since=2026-04-01T00:00:00Z&limit=1000'
```

Prometheus scrape:

```bash
curl https://127.0.0.1:9077/metrics
```

## HTTP ↔ MCP parameter coverage

A small set of parameters are surfaced by only one transport. The MCP
tool schema is authoritative via the per-tool `<ToolName>Request`
structs in `src/mcp/tools/<name>.rs` (schemars-derived; consumed by
`registered_tools()` in `src/mcp/registry.rs` and projected to
`tools/list` by `tool_definitions()`). The HTTP body / query types in
`src/models/` and the route handlers in `src/handlers/` are
authoritative for HTTP.

| Tool | Param | HTTP | MCP | Notes |
|---|---|---|---|---|
| `memory_store` | `ttl_secs` | ✓ | ✗ | HTTP-only (`CreateMemory.ttl_secs`). The MCP `memory_store` tool exposes neither `ttl_secs` nor `expires_at` — set the expiry afterwards with MCP `memory_update` (`expires_at`), or let the tier default apply. |
| `memory_store` | `expires_at` | ✓ | (via `update`) | HTTP body accepts; documented in the `POST /api/v1/memories` example. On MCP it lives on `memory_update`, not `memory_store`. |
| `memory_store` | `signature` | ✓ | ✓ | #626 Layer-3 — std-base64 detached Ed25519 over the `SignableWrite` envelope; upgrades `agent_id` claimed→`agent_attested`. Same wire on both transports. |
| `memory_store` | `created_at` | ✓ | ✓ | #626 Layer-3 — RFC 3339; **required when `signature` is present** (the signed timestamp, adopted verbatim; ±300 s freshness window). #3422 — must be the canonical storage-stable rendering (UTC, `+00:00`, microsecond-truncated). |
| `memory_recall` | `format` | ✓ | ✓ | Both transports (#1579 B4). `GET`/`POST /api/v1/recall` negotiate `json` (HTTP default) \| `toon` \| `toon_compact` before doing any work; an unrecognised value is a 400. MCP defaults to `toon_compact`. |
| `memory_recall` | `context_tokens` | ✓ | ✓ | Both transports. The `POST` body takes a JSON array; the `GET` query string takes the comma-separated form `context_tokens=alpha,beta` (#1622). |
| `memory_recall` | `min_score` | ✓ | ✓ | Both transports (v1.0.1 `#10741`; CLI `--min-score`). Optional finite `f64 >= 0.0` (default `None`; rejects `NaN`, `±Inf`, negative values, and `-0.0` with HTTP 400 / MCP error). Keeps candidates with final `score >= min_score` (inclusive) after reranking and `#518` session boost across SQLite and PostgreSQL 19.0. |
| `memory_search` | `format` | ✓ | ✓ | Both transports (#1579 B4). `GET /api/v1/search` negotiates the same three values with the same 400-on-unknown rule. |
| `memory_list` | `format` | ✗ | ✓ | **MCP-only.** `ListQuery` (`src/models/memory.rs`) carries no `format` field, so `GET /api/v1/memories` always answers JSON. |

**TOON on HTTP is worth taking.** The `toon` / `toon_compact` variants
return `text/plain` rendered by the same encoder the MCP tools use;
`toon_compact` eliminates repeated JSON field names and is mechanically
held `< 65%` of JSON bytes on the pinned 5-memory fixture
(`test_toon_size_invariant_5_memories_under_threshold`; actual savings
vary with payload shape and optional `AI_MEMORY_APPLICABILITY_COLUMNS`).
If you are paying for tokens on recall or search
results, request it explicitly — HTTP defaults to `json` purely for
backwards compatibility, not because it is the better wire.

> **Capabilities semantics (`#10836`):** On `GET /api/v1/capabilities` and
> MCP `memory_capabilities`, `{planned: false, enabled: false}` means the
> subsystem is **already shipped** and currently idle/unconfigured (for
> example `transcripts` before any rows land in `memory_transcripts`), not
> unbuilt or unplanned.

The single remaining gap (`memory_list` `format`) is a transport-level
surface-area difference captured here so operators don't re-derive it.

## v0.7.0 net-new endpoints

The HTTP routes added since v0.6.4. All accept the same auth +
agent-identity headers documented above. Wire-shape source of truth is
the per-domain handler modules under `src/handlers/`; the route-path
SSOT is `src/handlers/routes.rs` (#1558 batch 4), registered by the
router in `src/lib.rs`.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/v1/quota/status` | K8 quota status — read the calling agent's daily quota row. Auto-inserts a default row on first call. See [`docs/k8-quotas.md`](k8-quotas.html). MCP: `memory_quota_status`. |
| `GET`  | `/api/v1/approvals/stream` | K10 SSE approval channel — server-sent events for pending-approval state changes. See [`docs/k10-sse-approvals.md`](k10-sse-approvals.html). |
| `POST` | `/api/v1/approvals/{pending_id}` | K10 approval decide path — body `{"decision":"approve|deny","remember":"once|session"}` (`forever` is refused, #3394), HMAC-gated via `X-AI-Memory-Signature`, signature layout version 2 (#8495): signed over `<ts>.POST.<n>:<pending_id>@<m>:<X-Agent-Id>.<body>` (`<n>`, `<m>` = decimal byte lengths, #8546), a layout 1 signature is `401 legacy_unbound_approver`, and under `identity_mode = enforce` an unbound `X-Agent-Id` is `403 identity_binding_mismatch` (per-agent api-key bound to another agent, raised first by the transport middleware) or `403 attested_identity_required` (shared api-key), #8549. |
| `POST` | `/api/v1/auto_tag` | LLM auto-tag endpoint (v0.7 smart-tier surface; 503 when no LLM is configured). |
| `POST` | `/api/v1/expand_query` | HTTP parity for the MCP `memory_expand_query` tool. |
| `POST` | `/api/v1/kg/find_paths` | KG chain-walk over HTTP; relational recursive-CTE (bounded BFS) on SQLite **and** Postgres (not AGE Cypher — #2582 / #3297). |
| `POST` | `/api/v1/find_paths` | Alias for `/api/v1/kg/find_paths` (#934 — legacy callers). |
| `POST` | `/api/v1/links/verify` | Ed25519 link verification surface — wire shape: `{verified, attest_level, signature_present, observed_by, source_id, target_id, relation, findings}`. |
| `POST` | `/api/v1/links/raise-attest` | Admin-authenticated explicit link attestation raise (#10410): re-verifies a stored live or archived link's signature against the destination-enrolled key for `observed_by`, strictly raises `attest_level` under a full-row CAS guard, and appends a `link.attest_raised` signed event in the same transaction. |
| `DELETE` | `/api/v1/links` | Delete a link. Returns `{"deleted": true}` (bool — at least one row removed) or `{"deleted": false}`; `404 {"error": "not found"}` when the caller can read neither endpoint (#8994). |
| `GET`  | `/api/v1/contradictions` | Detect contradiction candidates (similar titles in a namespace). |
| `POST` | `/api/v1/memory_load_family` | HTTP parity for the always-on `memory_load_family` MCP loader. |
| `POST` | `/api/v1/capture_turn` | #1416 — L4 layered-capture HTTP mirror of MCP `memory_capture_turn` (idempotent per-turn write via `MemoryStore::capture_turn_idempotent`). |
| `POST` | `/api/v1/share` | #1095 — copy a memory into the recipient agent's `_shared/<from>→<to>/` namespace; body `{source_memory_id, target_agent_id}`. MCP: `memory_share`. |
| `POST` | `/api/v1/session/start` | HTTP parity for `memory_session_start` (auto-recall session boot). Near-duplicates are clustered (same as `ai-memory boot`); a representative row may carry `similar_count`. |
| `GET`  | `/api/v1/capabilities` | Capabilities envelope (schema_version `"3"`; `Accept-Capabilities` header negotiates v1/v2). MCP: `memory_capabilities`. |
| `POST` | `/api/v1/notify` | Agent-to-agent inbox message. Sender resolved from `X-Agent-Id` only (#901); body `agent_id` must match or 403. MCP: `memory_notify`. Every delivery is a NEW row (#3639): the stored `title` is `<subject> [<id prefix>]` (unique by construction), the caller's title is kept verbatim as `metadata.subject`, a repeated subject never merges into, overwrites or re-attributes an earlier message, and the receipt carries `id`, `title` and `subject`. |
| `GET`  | `/api/v1/inbox` | Read the calling agent's inbox — the messages it has not yet HANDLED. Handled = the recipient deleted the message (`DELETE /api/v1/memories/{id}`, archived on this namespace, see the delete route); reads never mark anything (#1869 purity) and there is no read marker — `access_count` counts touches, never handling ([#3730](https://github.com/alphaonedev/ai-memory-mcp/issues/3730)). `unread_only` is accepted for compatibility and narrows nothing (every listed message is unhandled); `unread_count == count`. MCP: `memory_inbox`; when `AI_MEMORY_AGENT_ID` is unset, access is bound to the same process-derived identity used by `memory_notify`, and an explicit `agent_id` must match it. MCP refuses startup when `AI_MEMORY_AGENT_ID` is configured empty or malformed. An isolated single-tenant process may explicitly set `[mcp] single_tenant_trust_all = true` to restore caller-unbound inbox selection; every use emits a WARN. |
| `GET`  | `/api/v1/inbox/stream` | v1.0.0 [#3465](https://github.com/alphaonedev/ai-memory-mcp/issues/3465) — SSE wake stream for the calling agent's OWN inbox (`handlers::inbox_sse`). One `agent_notified` frame per committed `memory_notify`, plus a synthetic `lagged` frame when a slow subscriber overruns the bounded broadcast buffer; keepalive every 15 s. Identity-bound at stream open — no delegation, no namespace widening, and an unresolved identity (absent `X-Agent-Id`, or a self-asserted `host:` principal) gets a stream that never emits; an unreadable `X-Agent-Id` is refused `400` at the authority layer (#9342). Frames carry the inbox row id, namespace, sender, a correlation id and a `sha256:` content digest — **never the body**; the woken client reads its mail through `GET /api/v1/inbox`. Fed from the in-process wake bus, not the webhook lane. No MCP twin (SSE has no MCP transport). |
| `GET`  | `/.well-known/agent-card.json` | #8444 / v1.1.0 #10813 — Public leak-free Agent2Agent (A2A 1.0) Agent Card. Served without authentication (bounded per-IP rate limiting, RFC 8785 JCS + detached EdDSA JWS signed with the daemon keypair; opt-out via `[a2a].public_agent_card = false` returns `404`). Declares `capabilities {streaming:false, pushNotifications:false, extendedAgentCard:false, extensions:[]}`, one `supportedInterfaces` entry (`protocolBinding:"JSONRPC"`, `protocolVersion:"1.0"`, url `<base>/api/v1/a2a`, where `<base>` is the configured `AI_MEMORY_PUBLIC_URL` or else the daemon's own scheme (`https` under TLS) and bind address, never the request `Host` or `X-Forwarded-Proto`), and the `apiKey` security scheme (header `x-api-key`). Authenticated callers can fetch the extended card via `GetExtendedAgentCard` on `POST /api/v1/a2a`. Served on both backends. |
| `POST` | `/api/v1/a2a` | #8444 / v1.1.0 #10813 — the ONE Agent2Agent JSON-RPC 2.0 endpoint. Behind `api_key_auth` plus a credential-derived agent identity (fail-closed; an open/keyless server answers `401`). Methods: `SendMessage` (synchronous: the Task is `TASK_STATE_COMPLETED` in the response), `GetTask`, `ListTasks`, `CancelTask`, `GetExtendedAgentCard`. Declared unsupported: `SendStreamingMessage`, `SubscribeToTask` answer `-32004`; the four `*TaskPushNotificationConfig` methods answer `-32003`; an unknown method answers `-32601`. Requires `Content-Type: application/json`; `A2A-Version` is accepted when absent or `1.0` (anything else `-32009`) and `A2A-Version: 1.0` is returned on every response the A2A handlers produce (a `401` from the shared authentication layer is answered before the handler runs and carries none). Every inbound message is stored in the caller's `_inbox/<caller>` and stamped with `content_principal` (the authenticated agent id, never `X-Agent-Id` or the body) and `a2a_role` (untrusted label). Optional `x-a2a-attestation` header is verified strictly (mandatory under `asi-hard` or `AI_MEMORY_A2A_CROSS_ORG_SOVEREIGN=1`; unattested interop is marked `claimed` with `M-13` weight `0.0`). A task owned by another caller answers `-32001` with HTTP `404`, never `403`. See *A2A error table* below and `docs/a2a-integration.md` section 10. |
| `GET`  | `/api/v1/a2a/stream` | v1.1.0 #10813 (CV-A3 Option B) — Authenticated SSE push plane for content-free A2A delivery events (`a2a_delivery_events`, schema `v111`). Behind `api_key_auth` + credential-bound agent identity (`401` for keyless/shared-key callers). Supports `Last-Event-ID` (or `?since_seq=`) monotonic cursor replay, optional `?namespace=` filter, synthetic `lagged` event carrying `min_retained_seq` when evicted or broadcast-lagged (never surfaces cross-tenant drop counts), subscribe-before-replay deduplication, and 15 s keepalive comments. Served on both SQLite and PostgreSQL. |
| `GET` `POST` `DELETE` | `/api/v1/skill/list`, `/api/v1/skill/register`, `/api/v1/skill/{id}`, `/api/v1/skill/{id}/resource`, `/api/v1/skill/{id}/export`, `/api/v1/skill/{id}/promote`, `/api/v1/skill/{id}/compose` | Cluster E API-2 (#767) — Agent Skills HTTP parity for the seven `memory_skill_*` MCP tools. **Admin-gated.** `…/export` writes on the daemon host and is **jailed** — see *Skills export root* below. |
| `POST` | `/api/v1/memory_smart_load`, `/api/v1/memory_reflect`, `/api/v1/memory_recall_observations`, `/api/v1/memory_reflection_origin`, `/api/v1/memory_dependents_of_invalidated`, `/api/v1/memory_export_reflection`, `/api/v1/memory_atomise`, `/api/v1/memory_calibrate_confidence`, `/api/v1/memory_verify`, `/api/v1/memory_replay`, `/api/v1/memory_subscription_replay`, `/api/v1/memory_subscription_dlq_list`, `/api/v1/memory_rule_list`, `/api/v1/memory_check_agent_action` | #1111 — 14 thin HTTP wrappers around the same-named MCP substrate handlers (`src/handlers/route_1111/mod.rs`); wire envelopes are byte-equal across MCP and HTTP. **`/api/v1/memory_recall_observations` is scoped to the caller ([#9366](https://github.com/alphaonedev/ai-memory-mcp/issues/9366)):** a ledger row is returned only to the agent it belongs to (`agent_id` equal to the request principal) or to an admin caller; the anonymous shared-key caller, which owns nothing, reads no row, and rows with no `agent_id` are visible to an admin only. The MCP tool applies the same scope from the session authority; the CLI (local operator on its own file) lists every row. The route is served on both SQLite and PostgreSQL (`postgres_endpoint_supported` allows `POST /api/v1/memory_recall_observations`). `memory_subscription_replay` events carry `delivery_status`: `ack` / `failed` are terminal; **`pending` means no terminal status was recorded — including a delivery that settled but whose terminal status write failed** ([#3659](https://github.com/alphaonedev/ai-memory-mcp/issues/3659)), so the field alone cannot separate in-flight from lost; a row still `pending` past the 60 s settle window is the lost case (`doctor` warns; the reliable write is [#3735](https://github.com/alphaonedev/ai-memory-mcp/issues/3735)). **`/api/v1/memory_calibrate_confidence` is a caller-scoped aggregate ([#3507](https://github.com/alphaonedev/ai-memory-mcp/issues/3507)):** the report's `baselines` NAME namespaces, so the sweep is computed only over rows the caller can read, using the store's own visibility predicates (subtree scopes, owner-keyed `scope=private`, substrate exclusion) on BOTH backends. `X-Agent-Id` is REQUIRED — an absent header answers `403`, never the pre-#3507 corpus-wide sweep, because the shared resolver would otherwise synthesize a per-request `anonymous:req-…` that owns no rows. An admin caller (the existing `is_admin_caller_trusted` gate) keeps the global aggregate; every other caller is scoped, and for a scoped caller the sweep is strictly read-only (the `recall_outcome` backfill is admin-only, so `consumption_utility` may report `null`). |
| `GET`  | `/api/v1/admin/quarantine` | v1.0.0 [#2402](https://github.com/alphaonedev/ai-memory-mcp/issues/2402) — list the memories currently held in federation quarantine (`handlers::list_quarantined`). **Admin-gated.** Identifying metadata ONLY (id, namespace, title, source, kind, timestamps) — never `content`: a quarantined row is untrusted input by construction and its content may be an at-rest seal sentinel. `?namespace=` narrows, `?limit=` pages (clamped to 1000). Under record-stop, both SQLite and PostgreSQL return the canonical sanitized `503 RECORD_STOPPED` envelope ([#10675](https://github.com/alphaonedev/ai-memory-mcp/issues/10675)). |
| `POST` | `/api/v1/admin/quarantine/{id}/release` | v1.0.0 [#2402](https://github.com/alphaonedev/ai-memory-mcp/issues/2402) — release one quarantined memory back to `lifecycle_state=open` (`handlers::release_quarantined`), the operator half of the [#1948](https://github.com/alphaonedev/ai-memory-mcp/issues/1948) route-OUT contract that shipped with no caller. **Admin-gated**; the audit actor is the principal `require_admin` RETURNS — an id it admits only when it is on the admin allowlist AND the deployment has request authentication configured (#1570), and, under the `enforce` identity-binding posture, only when it is key-attested to a per-agent api key (#2044). The handler never reads `X-Agent-Id` itself. Appends a `memory.dequarantined` signed audit row in the SAME transaction as the state change on both backends. Under record-stop, both SQLite and PostgreSQL fail closed with the canonical sanitized `503 RECORD_STOPPED` envelope ([#10675](https://github.com/alphaonedev/ai-memory-mcp/issues/10675)). Boids item 3 R2.5 ([#3266](https://github.com/alphaonedev/ai-memory-mcp/issues/3266)): the SAME route also releases a `contaminated` row — chosen by the state observed under the row lock, never by the caller — restoring the recorded `metadata.contamination.prior_lifecycle_state` when it is a visible state (else `open`), removing the marker, and appending a signed `swarm.decontaminate` event (payload binds the released prior / `contaminated_from` / `stamped_at`) instead of `memory.dequarantined`; the response shape is unchanged. Idempotent: an id that is neither quarantined nor contaminated answers `200 {"released": false}` and writes nothing (deliberately not `404` — that would leak the existence of rows this surface does not return). |
| `POST` | `/api/v1/memory_swarm_rewind` | v1.0.0 Boids item 3 ([#3266](https://github.com/alphaonedev/ai-memory-mcp/issues/3266), [#10646](https://github.com/alphaonedev/ai-memory-mcp/issues/10646) `G-02`/`G-08`/`G-13`/`G-17`) — **admin-only** cascade rewind, served on BOTH SQLite and PostgreSQL `19.0` (with CLI `ai-memory swarm-rewind --store-url` PG parity; MCP `memory_swarm_rewind` stays stdio/SQLite-only). Body `{to, max_depth?, freeze_routines?, auto_freeze?, include_recall_consumers?, dry_run?}`; `to` is a memory id (in any lifecycle state) or a checkpoint id naming a root; `max_depth` supports up to **256 hops** (`LINEAGE_MAX_NODES = 10_000`, reporting `truncated: bool` and `max_depth_reached`). Contaminates the root and its bounded `derives_from` descendants (plus optional indirect `recall_observations` consumers when `include_recall_consumers: true`), freezes named and auto-discovered routines (`auto_freeze: true`), reports `#3323` lineage token/cost rollups, and appends ONE signed `swarm.rewind` event in one transaction; idempotent (a re-run reports `already_rewound`, no second event); `dry_run` writes nothing. `issued_by` is the server-resolved admin principal, never `X-Agent-Id` (non-admin → `403`). Record-stopped → `503 RECORD_STOPPED`. Envelope is byte-equal to the MCP tool's. Cross-node authenticated rewind directives use `SignedRewindIntent` (`src/federation/rewind_intent.rs`, `G-02`). |
| `GET`  | `/api/v1/tools/list` | MCP `tools/list` mirror for harness ops — returns the live tool surface for the daemon's profile (**107** advertised entries at `--profile full`; **7** family tools at `core`, **8** on the wire with always-on `memory_capabilities`) — SSOT: `Profile::full()/core().expected_tool_count()` in `src/profile.rs`. |

`tools/list` (MCP JSON-RPC and this HTTP mirror) ships a compacted gist per tool so the payload stays inside the C5 token budget. Full per-tool docs and schemas are not duplicated onto each label: call the always-on `memory_capabilities` bootstrap with `{ "verbose": true }` (add `family` + `include_schema` to drill one family). The compact `memory_capabilities` description on the wire is itself that pointer (`Discover runtime capabilities; full per-tool docs: verbose=true`).

`memory_export_reflection` (#3551) resolves the HTTP caller from the bound request
headers on SQLite and PostgreSQL, then admits the reflection and every linked
source before returning content or lineage. Hidden and missing members refuse
alike with `reflection not found: <requested reflection id>`. An admin read
exemption requires both explicit enrollment and the existing trusted/identity-bound
admin predicate. The same rule covers SQLite `POST /api/v1/skill/{id}/promote`,
which retains its admin-only admission and records the resolved actor in
`metadata.promoted_by`. Promotion no longer creates deleted-source stubs: missing
or hidden sources refuse before bundle/resource registration or promotion audit.
PostgreSQL promotion remains 501 (#3183); its allowed path is not applicable until
#2804. Unscoped substrate namespaces remain excluded.

`GET /api/v1/skill/{id}`, `GET /api/v1/skill/{id}/resource`,
`POST /api/v1/skill/{id}/export` and `POST /api/v1/skill/{id}/compose` verify the
skill digest, every resource digest and the stored signature on each read
(#8834) and render one closed vocabulary: `404` for `skill not found: <id>`
(a missing skill and a skill the caller may not read alike)
or `resource not found: skill_id=<id> path=<path>`, `400` for a verify-on-read
failure (`skill integrity check failed: ...`, including a signer named without
a signature; see
[`agent-skills.md`](agent-skills.html#ed25519-attestation)) or a reference-only
resource, and the sanitized `500` for a store or decode failure and anything
else (#1261). Export additionally answers `400` with its own target-folder
refusals (#3762). `signing_agent` appears in a read payload only for a
signature that verified. `GET /api/v1/skill/list` returns at most 1000 rows
with `truncated: true` when more matched, and answers the sanitized `500`
when the store fails rather than an empty list. `POST /api/v1/skill` refuses
caller-supplied metadata keys beginning with `_` with `400` (#8832), except a
top-level `_visibility` binding in exactly the shape promote stamps for the
authenticated admin caller; a binding naming another principal is refused
with a message naming the remedy (see
[`agent-skills.md`](agent-skills.html#round-trip-semantics)).


HTTP `POST /api/v1/capture_turn` uses the HTTP-direct attestation posture (#3406): unsigned requests are refused with `403 ATTESTATION_FAILED` by default; `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` or `false` explicitly permits them and emits an audit admission event. A presented host signature must verify against the L4 host-key allowlist **and** the resolved caller's bound public key, on both SQLite and PostgreSQL; the opt-out never relaxes these checks. The legacy envelope signs only `host_session_id`, `host_turn_index`, `role`, and `content` (NUL-separated), so it remains `signed_by_peer`, never `agent_attested`: identity, namespace, and timestamp are not signed fields. Durable `(session, turn)` deduplication makes repeats idempotent (`200`, the original memory ID, no new write); the 600-second `SignableWrite` replay ledger does not apply. MCP capture behavior is unchanged. A fully bound capture envelope is tracked separately in #3575.

#### A2A error table (#8444)

`POST /api/v1/a2a` answers every failure as a JSON-RPC error envelope. Parse
errors (`-32700`) and invalid requests (`-32600`) answer HTTP `200`, per
JSON-RPC over HTTP; every other code maps as below.

| Code | Meaning | HTTP |
|---|---|---|
| `-32001` | task not found (also another caller's task) | 404 |
| `-32002` | task not cancelable (terminal state) | 400 |
| `-32003` | push notification not supported | 400 |
| `-32004` | operation not supported (streaming, subscribe, extended card) | 400 |
| `-32005` | content type not supported (non-JSON request, or a `file` part) | 400 |
| `-32006` | invalid agent response | 500 |
| `-32007` | authenticated extended card not configured | 400 |
| `-32008` | extension support required | 400 |
| `-32009` | version not supported (`A2A-Version` other than `1.0`) | 400 |
| `-32601` | method not found | 404 |
| `-32602` | invalid params (includes `pageSize` below 1 and a `taskId`/`contextId` mismatch) | 400 |
| `-32603` | internal error | 500 |

`ListTasks` is scoped to the caller; `pageSize` above 100 is clamped to 100;
a negative `historyLength` clamps to 0. Terminal tasks are retained per agent
up to a fixed bound (the oldest terminal tasks beyond it are pruned; active
tasks are never pruned).

#### Skills export root (#3357)

`POST /api/v1/skill/{id}/export` — and its MCP (`memory_skill_export`) and CLI
(`ai-memory skill export`) twins — write `SKILL.md` plus a `resources/` subtree
on the **daemon host**. The caller-supplied `target_folder` is therefore
CONFINED to an export root, resolved fail-closed before any filesystem I/O:

| Rung | Root | Created? |
|---|---|---|
| `AI_MEMORY_SKILLS_EXPORT_ROOT` is set | that directory | **No** — it must already exist, so an env typo REFUSES rather than silently minting a jail somewhere nobody meant |
| unset (default) | `skills-export` **beside the resolved store** — the parent directory of the `--db` path this process opened, plus `/skills-export` | Yes, on first export, mode `0700` |

If neither rung resolves to an existing directory (for example an in-memory
store with no configured root), the export is REFUSED — it never falls back to
an unconfined write.

A `target_folder` is then refused unless it resolves INSIDE that root: a `..`
component is rejected lexically before any I/O, a relative path is anchored at
the root, and the deepest existing ancestor is canonicalized so a planted
symlink out of the root (`<root>/link -> /etc`) collapses and is caught.
Containment is re-asserted after the directory is created, before `SKILL.md` is
written. The response still echoes the caller's `target_folder` spelling, so the
documented register→export round-trip is unchanged.

This is the write-side twin of the `AI_MEMORY_SKILLS_IMPORT_ROOT` register jail
(#1923). The process working directory is deliberately NOT the fallback root: a
daemon's CWD is arbitrary — frequently `/` or `$HOME` — which is not a jail.

> **Total HTTP surface at v1.1.0: 109 unique URL paths across 124
> production route registrations** (several paths carry more than one
> method), on the sqlite-backed daemon and on the postgres-backed daemon
> under `--features sal-postgres`. Both numbers are pinned in
> `src/lib.rs` as `EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT = 109` and
> `EXPECTED_PRODUCTION_ROUTES_COUNT = 124`, asserted by
> `tests/route_count_invariant.rs`. Three further routes are
> `#[cfg(test)]`-gated and never registered in a production build
> (`EXPECTED_TEST_ROUTES_COUNT = 3`).
>
> Re-derive the path count yourself against the route-path SSOT:
>
> ```bash
> grep -oE '"/[^"]*"' src/handlers/routes.rs | sort -u | wc -l
> ```
>
> That count is `EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT` (109): the
> `/api/v1/*` paths plus the bare `/metrics` and `/.well-known/agent-card.json`. Do not count `.route(`
> occurrences in `crates/ai-memory-http/src/router.rs` to get the registration total — the
> router also registers test-only routes under `#[cfg(test)]`, so a
> raw grep overcounts; the pinned const is the answer.
>
> **Postgres parity (`#2804`).** `postgres_endpoint_supported()`
> (`src/handlers/postgres_gate/route_allowlist.rs`) covers all **109 of 109
> unique production URL paths** (`124` of `124` route registrations; **0
> routes returning 501 NOT IMPLEMENTED** on a Postgres-backed daemon),
> including all 8 native PostgreSQL Agent Skills routes (`#2804`) and all 5
> `v110_surfaces` paths (`#10765`/`#10806`).

### v0.8.0 + v1.0.5 coordination endpoints

The #1718 Pillar-1 and `#10830` (`ARCH-03`) distributed-coordination HTTP
surfaces (available on both SQLite and PostgreSQL backends).

`memory_routine_run` admits only the routine owner when a caller identity is
enforced (#3506). An owner mismatch refuses before run, audit, action, edge or
quota writes; an ownerless legacy row refuses with `ROUTINE_OWNER_UNKNOWN`.
Both SAL backends enforce the authenticated `CallerContext.agent_id`, without
an `as_agent` or admin visibility exemption. MCP/local execution without an
enforced caller retains the single-operator identity ladder. Run metadata
`agent_id`, action attribution, audit actor and storage charges use the resolved
caller. Delegated routine execution is deferred to #3576.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/actions/frontier` | List ready/unblocked coordination actions in a namespace (`handlers::coordination::leases::action_frontier`, `#10830` `ARCH-03`). Supported on SQLite and PostgreSQL. MCP: `memory_action_frontier`. |
| `POST` | `/api/v1/actions/{id}/transition` | Coordination action-state transition (`handlers::transition_action`) — local CAS write + W-of-N federation fanout. MCP: `memory_action_transition`. |
| `POST` | `/api/v1/leases` | Acquire an exclusive time-bounded lease on a coordination action (`handlers::coordination::leases::lease_acquire`, `#10830` `ARCH-03`). Returns `409 Conflict` when held by another caller and `503 RECORD_STOPPED` under record-stop on both SQLite and PostgreSQL. MCP: `memory_lease_acquire`. |
| `POST` | `/api/v1/leases/renew` | Extend an active lease held by the authenticated caller (`handlers::coordination::leases::lease_renew`, `#10830` `ARCH-03`). Returns `503 RECORD_STOPPED` under record-stop on both SQLite and PostgreSQL. MCP: `memory_lease_renew`. |
| `POST` | `/api/v1/leases/release` | Voluntarily release an active lease held by the authenticated caller (`handlers::coordination::leases::lease_release`, `#10830` `ARCH-03`). Returns `503 RECORD_STOPPED` under record-stop on both SQLite and PostgreSQL. MCP: `memory_lease_release`. |
| `GET` | `/api/v1/leases/{action_id}` | Inspect the current active lease on a coordination action (`handlers::coordination::leases::lease_get`, `#10830` `ARCH-03`). Supported on SQLite and PostgreSQL. MCP: `memory_lease_get`. |
| `POST` | `/api/v1/signals` | Signed inter-agent signal send (`handlers::send_signal`) — local write + W-of-N fanout. The sender is always the authenticated caller (`X-Agent-Id`), never a body `from_agent`. MCP: `memory_signal_send`; in forward mode a `from_agent` that differs from the enforced caller (`AI_MEMORY_AGENT_ID`) is refused with `agent_id mismatch` before any network I/O (#8496). |

### v0.9.0 + v1.0.0 net-new endpoints

The paths below complete the unique-path inventory. Each is
registered in `crates/ai-memory-http/src/router.rs` against the corresponding
`src/handlers/routes.rs` const, so the path string here is the SSOT
value, not a transcription.

| Method | Path | Purpose |
|---|---|---|
| `PUT` | `/api/v1/agents/{id}/pubkey` | Bootstrap an Ed25519 attestation public key for a registered agent (`handlers::bind_agent_pubkey`, [#1539](https://github.com/alphaonedev/ai-memory-mcp/issues/1539)). **Admin-gated, and since v1.0.0 [#3464](https://github.com/alphaonedev/ai-memory-mcp/issues/3464) it requires a proof of possession** answering a challenge from the route below. Candidate proof is accepted only when no key/history exists or for an idempotent same-key retry; a distinct replacement must use the current-key-signed lineage succession (`ai-memory identity succeed`). The bound key is what the write-attestation and federation author-verification paths check a presented signature against — see §"Admin-gated endpoints". CLI twin: `ai-memory agents bind-key`. Per [#8574](https://github.com/alphaonedev/ai-memory-mcp/issues/8574) the `AI_MEMORY_ADMIN_HEADER_TRUST=1` opt-in works only while this daemon's enrolled registry is empty (bootstrap, or after every key is revoked; emptiness is confirmed by an authoritative store read, and a store error refuses, recorded with reason `header_trust_refused_registry_unreadable`): it is ignored on this route once any per-agent api key is enrolled (`403`, reason `header_trust_refused_registry_enrolled`). |
| `POST` | `/api/v1/agents/{id}/pubkey/challenge` | Issue the single-use, domain-separated bind challenge the candidate key must sign (`handlers::bind_agent_pubkey_challenge`, [#3464](https://github.com/alphaonedev/ai-memory-mcp/issues/3464)). **Admin-gated.** Returns `{nonce, expires_at, transcript_b64}`; both the agent id and the candidate key are inside the signed transcript, so a challenge minted for one pair can never admit the bind of another. CLI twin: `ai-memory agents bind-challenge` (+ `bind-key --proof-file`). Per [#8574](https://github.com/alphaonedev/ai-memory-mcp/issues/8574) the `AI_MEMORY_ADMIN_HEADER_TRUST=1` opt-in works only while this daemon's enrolled registry is empty (bootstrap, or after every key is revoked; emptiness is confirmed by an authoritative store read, and a store error refuses, recorded with reason `header_trust_refused_registry_unreadable`): it is ignored on this route once any per-agent api key is enrolled (`403`, reason `header_trust_refused_registry_enrolled`). |
| `POST` | `/api/v1/agents/{id}/api-key` | MINT or BIND a per-agent HTTP api-key (`handlers::agent_api_key::mint_agent_api_key`, [#3474](https://github.com/alphaonedev/ai-memory-mcp/issues/3474)). **Admin-gated** through the canonical `require_admin` gate AND a verified principal ([#8535](https://github.com/alphaonedev/ai-memory-mcp/issues/8535)): the admin must present its own enrolled per-agent key (or the operator opted into `AI_MEMORY_ADMIN_HEADER_TRUST=1` with no per-agent key enrolled (bootstrap, or after every key is revoked; confirmed by an authoritative store read, and a store error refuses, recorded with reason `header_trust_refused_registry_unreadable`), [#8574](https://github.com/alphaonedev/ai-memory-mcp/issues/8574)); a claimed admin header is `403` with an audit row; a non-admin gets the same generic `403 {"error":"admin role required"}` whether or not the agent exists. Body `{}` MINTS a fresh 256-bit token and returns it **exactly once** as `token`; `{"token": "<operator-supplied>"}` BINDS that token's digest and echoes nothing back — a supplied token must be at least 32 bytes (`MIN_SUPPLIED_TOKEN_BYTES`, the same width the mint form draws; 16 is the floor it may never be lowered past), and a shorter one is a fixed `400 {"error":"token too short","min_token_bytes":32}` that echoes nothing of the candidate and binds nothing. Only `sha256(token)` is ever persisted (the #2044 contract) and only its 12-hex-character `key_fingerprint` is ever logged or audited. The response is `Cache-Control: no-store`, and the route is REFUSED unless the daemon's listener is loopback or TLS-terminated in-process — a minted bearer secret must not cross a cleartext off-host hop that `AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK` merely acknowledges. **The TARGET must be a REGISTERED agent** ([#3535](https://github.com/alphaonedev/ai-memory-mcp/issues/3535)): an id the `_agents` roster does not know is refused with `404 {"error":"agent_not_registered"}` and nothing is bound, because a key bound to an id nothing registered is a credential for a principal that does not exist — every other identity control (the governance `registered` level, the approver-eligibility gate, `agents bind-key`) consults that roster, and a typo'd `{id}` would otherwise mint a live bearer secret none of them can see. Register the target first with `POST /api/v1/agents`, then enrol its key; the refusal is reachable only after `require_admin` admits, so it is no oracle beyond what that gate already grants, and the CLI twin is deliberately NOT gated this way (it is a shell on the data tier, the bootstrap and recovery path). **A supplied token whose digest is already enrolled to a DIFFERENT agent is refused** with `409 {"error":"api_key_already_bound"}` and nothing changes (#3535): `agent_api_keys` is keyed by `sha256(token)`, so the previous upsert silently RE-POINTED a live bearer credential at another principal; the refusal names no incumbent, and re-binding the SAME `(agent, token)` pair remains an idempotent success that does not move the recorded `bound_at`. Rate-limited per admitted caller (10 mints / 60 s; the N+1th is `429 rate_limited`) — the window is FIXED, not sliding, so a caller straddling a boundary can issue up to **2N (twenty) mints across two adjacent seconds** (#3535); that is burst-shaping, not a bypass of the cap, and a sliding window is deliberately not used. **When the identity namespace's governance policy parks a MINT, the token is returned to the APPROVER, not to the requester** (#3535): the `202` carries a `pending_id` and NO token, because a token cannot be produced at queue time and delivered later without persisting it in raw form — the mint is deferred to the apply step, so the token appears exactly once, in the `200` the approving principal receives. (The queued BIND form has no such wrinkle: its payload already carries the digest of a token the operator holds.) Effective through the #3418 live registry with NO daemon restart. A malformed `{id}` is refused with a `400` on SHAPE alone BEFORE any audit row is written ([#3530](https://github.com/alphaonedev/ai-memory-mcp/issues/3530)), so a never-validated path segment cannot reach the signed chain; the `400` depends on neither target existence nor transport posture. **Behind a TLS-terminating reverse proxy this route refuses by design** — see [ADMIN_GUIDE "Minting an api-key behind a TLS-terminating reverse proxy"](ADMIN_GUIDE.md#minting-an-api-key-behind-a-tls-terminating-reverse-proxy-3474--3531) for the supported CLI / loopback / native-TLS paths; there is no trust-the-proxy header. CLI twin: `ai-memory agents bind-api-key`. |
| `POST` | `/api/v1/agents/{id}/api-key/revoke` | REVOKE every api-key bound to the agent (`handlers::agent_api_key::revoke_agent_api_key`, [#3474](https://github.com/alphaonedev/ai-memory-mcp/issues/3474)). **Admin-gated, verified principal required** ([#8535](https://github.com/alphaonedev/ai-memory-mcp/issues/8535); a claimed admin header is `403`). Revoking your OWN key is IMMEDIATE — a principal that believes its credential is compromised must never be told to find a second operator first. Revoking ANOTHER principal's key, or the LAST enrolled key on the deployment (which would make the identity gate inert in every mode, [#1985](https://github.com/alphaonedev/ai-memory-mcp/issues/1985)), returns `202` with a `pending_id`: a DIFFERENT registered approver must re-POST `{"approve_pending_id": "<id>"}` with the K10 `X-AI-Memory-Signature` / `X-AI-Memory-Timestamp` headers, signed over `<ts>.POST.<n>:<pending_id>@<m>:<approver-agent-id>.<body>` (`<n>`, `<m>` = the decimal byte lengths of the two ids, #8546) — the approver is INSIDE the signed subject (the same layout version 2 subject `POST /api/v1/pending/{id}/approve` and `POST /api/v1/approvals/{pending_id}` use since #8495), so a captured signature cannot be presented by a different principal. Self-approval is refused, and one approval applies exactly once: a decided row is `409`, never a re-application. The last-key rule is enforced ATOMICALLY in the store — the count and the delete run in ONE transaction ([#3529](https://github.com/alphaonedev/ai-memory-mcp/issues/3529)), so two concurrent self-revokes by the last two key-holders can never both apply; the loser is parked with `reason: "last_enrolled_key"` instead of emptying the registry. Every `202` carries `empties_registry`, so an approver is told whether approving leaves the deployment with NO enrolled keys, and an approval that did NOT disclose that is re-checked at APPLY time: if the target has since become the last key the apply is refused with `409 {"error":"revoke_would_empty_registry"}`, nothing is revoked, and the refusal is audited. Unlike the mint/bind form, revoke is deliberately NOT gated on the target being a registered agent ([#3535](https://github.com/alphaonedev/ai-memory-mcp/issues/3535)): refusing a revocation is strictly worse than performing one, and revoking a key bound to an unregistered id is exactly the cleanup an operator needs for a binding that predates that rule. CLI twin: `ai-memory agents revoke-api-key`. Per [#8574](https://github.com/alphaonedev/ai-memory-mcp/issues/8574) the `AI_MEMORY_ADMIN_HEADER_TRUST=1` opt-in works only while this daemon's enrolled registry is empty (bootstrap, or after every key is revoked; emptiness is confirmed by an authoritative store read, and a store error refuses, recorded with reason `header_trust_refused_registry_unreadable`): it is ignored on this route once any per-agent api key is enrolled (`403`, reason `header_trust_refused_registry_enrolled`). |
| `GET` | `/api/v1/memories/{id}/lineage` | Walk a memory's derivation lineage-DAG — ancestors/descendants over the provenance relation subset `derived_from` / `reflects_on` / `derives_from` (`handlers::get_lineage`, v0.9.0 G13-mem [#1859](https://github.com/alphaonedev/ai-memory-mcp/issues/1859)). Three-surface parity with the `memory_lineage` MCP tool and `ai-memory lineage`. Requires the lineage DAG to be enabled (`AI_MEMORY_LINEAGE_DAG`, default on). |
| `POST` | `/api/v1/memories/{id}/corroborate` | Multi-writer / distinct-model corroboration gate (`handlers::corroborate_memory`, [#10646](https://github.com/alphaonedev/ai-memory-mcp/issues/10646) `G-03b`). Authenticated/attested non-anonymous caller required (never trusts unauthenticated bare `X-Agent-Id`), record-stop gated (`503 RECORD_STOPPED`). Rejects self-corroboration and duplicate writers (`409`), applies `same_model_family_discount` (default `0.5`) to monoculture echo, promotes `asserted -> corroborated -> established`, and atomically appends a signed `memory.corroborated` audit event on both SQLite and PostgreSQL. MCP: `memory_corroborate` (`Family::Power`). |
| `POST` | `/api/v1/memories/resolve` | Atomic resolve (`handlers::resolve_memory`, [#10816](https://github.com/alphaonedev/ai-memory-mcp/issues/10816)). Body `{winner_id, loser_id, mode?: "demote" | "archive"}`. Served on both SQLite and PostgreSQL in a single transaction: locks endpoints, enforces `#1786`/`#1929` ownership on both winner and loser (plus `#10040` attestation when required), inserts `winner_id supersedes loser_id`, either demotes (`priority = 1, confidence = 0.1`) or archives (`archive_reason = "superseded"`, preserving links in `archived_memory_links`) the loser, and extends the winner's TTL floor. Fires `memory_link_created` and `#3324` contamination hook post-commit. MCP: `memory_resolve` (`Family::Graph`). CLI: `ai-memory resolve <winner_id> <loser_id> [--archive]`. |
| `GET` | `/api/v1/cost` | Live token & spend observability (`handlers::get_cost`, [#3323](https://github.com/alphaonedev/ai-memory-mcp/issues/3323) / [#10646](https://github.com/alphaonedev/ai-memory-mcp/issues/10646) `G-12`). Read-only across both SQLite and PostgreSQL `19.0` (stays live under record-stop). Query params: `namespace`, `lineage_id`, `max_depth`, `all_namespaces=true`; surfaces `#3323` content-token rollups, advisory micro-USD (`AI_MEMORY_COST_MICRO_USD_PER_1K_TOKENS`), and optional caller-reported `metadata.cost_attribution` (`model`, `estimated_usd_micros`). Paired with `ai-memory cost --store-url`, MCP `memory_cost` (`Family::Power`, read-only), and 6 Prometheus `ai_memory_cost_*` gauges. |
| `POST` | `/api/v1/memories/detect-contradiction` | Calibrated contradiction adjudication (`handlers::detect_contradiction_http::detect_contradiction_http`, [#3806](https://github.com/alphaonedev/ai-memory-mcp/issues/3806) / [#10646](https://github.com/alphaonedev/ai-memory-mcp/issues/10646) `G-07`). Served on both SQLite and PostgreSQL `19.0`. Body `{id_a, id_b, conserve?: bool (default false)}`. Uses the configured `[decision]` provider (`heuristic` / `ollama` / `http`, fail-closed `abstain_threshold = 0.65`); when `conserve: true` and verdict is `"contradicts"`, atomically persists the canonical `contradicts` edge and soft-loser metadata (`conserve_contradiction_pg` on Postgres), activating `0.5×` `soft_loser_penalty` in recall. MCP: `memory_detect_contradiction`. |
| `POST` | `/api/v1/admin/quarantine/{id}/release-subtree` | Atomic subtree decontamination (`handlers::release_quarantined_subtree`, [#10646](https://github.com/alphaonedev/ai-memory-mcp/issues/10646) `G-13`/`G-17`). **Admin-gated**, record-stop gated (`503 RECORD_STOPPED`), served on both SQLite and PostgreSQL `19.0`. Walks contaminated provenance descendants rooted at `{id}`, restores each row's `prior_lifecycle_state`, strips `metadata.contamination`, and appends ONE signed `swarm.decontaminate` audit event in a single transaction. CLI twin: `ai-memory quarantine release <id> --subtree [--operator-key <PATH>]`. |
| `POST`, `GET` | `/api/v1/admin/record-stop` | Fleet record-stop & read-freeze control (`handle_record_stop_http` / `handle_record_stop_status_http`, [#10646](https://github.com/alphaonedev/ai-memory-mcp/issues/10646) `G-02`). **Admin-gated**, served on both SQLite and PostgreSQL `19.0` (`GET` and admin lift stay accessible even while caller reads are frozen). `POST` accepts `{action?: "engage"|"stop"|"lift"|"resume", engage?: bool, freeze_reads?: bool, fleet?: bool, reason?: String}`; `freeze_reads: true` returns `503 RECORD_STOPPED` on caller read endpoints; `fleet: true` broadcasts an Ed25519-signed `SignedFleetRecordStop` to enrolled peers. CLI twin: `ai-memory stop --freeze-reads --fleet`. |
| `POST` | `/api/v1/checkpoints/{id}/resolve` | Resolve a commit-checkpoint (`handlers::resolve_checkpoint`, [#2391](https://github.com/alphaonedev/ai-memory-mcp/issues/2391)) — local resolve plus W-of-N federation fanout via `federation::broadcast_checkpoint_resolution_quorum`. This is the SEND leg of the FED-RQ-01 ([#1936](https://github.com/alphaonedev/ai-memory-mcp/issues/1936)) checkpoint-federation transport; the receive leg is gated by `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` (fail-closed by default). MCP: `memory_checkpoint_resolve`. |
| `POST` | `/api/v1/skill/{id}/retire` | Retire or unretire a skill lineage (`handlers::skill_retire_route`, [#2024](https://github.com/alphaonedev/ai-memory-mcp/issues/2024)). **Admin-gated and reversible** — it sets the schema-v82 `retired_at` / `retired_by` / `retire_reason` columns and deletes nothing. Pass `unretire=true` to reverse. The irreversible sibling `memory_skill_delete` is deliberately MCP-only with no HTTP route; see [`agent-skills.md`](agent-skills.html). |
| `GET` | `/api/v1/memories/{id}/payload` | Fetch the content-addressed immutable payload and attestation metadata for a memory record (`handlers::v110_surfaces::get_memory_payload`, [#10765](https://github.com/alphaonedev/ai-memory-mcp/issues/10765) / [#10806](https://github.com/alphaonedev/ai-memory-mcp/issues/10806)). Served on both SQLite and PostgreSQL. |
| `GET`, `POST` | `/api/v1/skills/{id}/outcomes` | Read or record anti-echo `skill_outcomes` verification evidence (`handlers::v110_surfaces::{list_skill_outcomes,record_skill_outcome}`, [#10765](https://github.com/alphaonedev/ai-memory-mcp/issues/10765) / [#10806](https://github.com/alphaonedev/ai-memory-mcp/issues/10806)). Record-stop gated on `POST`; feeds the skill promotion and rollback gates on both SQLite and PostgreSQL. |
| `POST` | `/api/v1/skills/{id}/rollback` | Trigger an audited skill rollback and cooldown quarantine window when independent `skill_outcomes` evidence degrades (`handlers::v110_surfaces::trigger_skill_rollback`, [#10765](https://github.com/alphaonedev/ai-memory-mcp/issues/10765) / [#10806](https://github.com/alphaonedev/ai-memory-mcp/issues/10806)). **Admin-gated**, record-stop gated, served on both SQLite and PostgreSQL. |
| `POST` | `/api/v1/sovereign/agreements/verify` | Verify a signed cross-organization sovereign data-sharing agreement envelope (`handlers::v110_surfaces::verify_sovereign_agreement`, [#10765](https://github.com/alphaonedev/ai-memory-mcp/issues/10765) / [#10806](https://github.com/alphaonedev/ai-memory-mcp/issues/10806)). Stateless verification endpoint; fails closed on invalid signatures or expired terms. |
| `POST` | `/api/v1/sovereign/erase-receipts/verify` | Verify a signed cross-organization erasure receipt (`handlers::v110_surfaces::verify_sovereign_erase_receipt`, [#10765](https://github.com/alphaonedev/ai-memory-mcp/issues/10765) / [#10806](https://github.com/alphaonedev/ai-memory-mcp/issues/10806)). Fails closed on signature, subject, or scope mismatch. |

### v0.7.0 net-new MCP tools

The 31 MCP tools added since v0.6.4 are documented inline in
`src/mcp/registry.rs` and enumerated in
[`docs/MIGRATION_v0.7.md` §"New MCP tools"](MIGRATION_v0.7.html#new-mcp-tools).
Highlights for HTTP-equivalent surfaces:

| MCP tool | HTTP equivalent | Notes |
|---|---|---|
| `memory_load_family` | `POST /api/v1/memory_load_family` | Always-on. |
| `memory_quota_status` | `POST /api/v1/quota/status` | K8. |
| `memory_find_paths` | `POST /api/v1/kg/find_paths` | J7. |
| `memory_verify` | `POST /api/v1/links/verify` | H4. |
| `memory_pending_list` / `memory_pending_approve` / `memory_pending_reject` | `GET /api/v1/pending`, `POST /api/v1/pending/{id}/approve`, `POST /api/v1/pending/{id}/reject` | K10. The MCP tool names changed from the v0.7-alpha drafts (`memory_approval_pending` / `memory_approval_decide`); the HTTP paths are stable. |
| `memory_agent_register` / `memory_agent_list` | `POST /api/v1/agents`, `GET /api/v1/agents` | `meta` family. Register an NHI agent (`agent_type`, `capabilities`) in `_agents` (refreshes `last_seen_at`, preserves `registered_at`) and list every registered agent (ordered by `registered_at`). `agent_id` is CLAIMED, not attested — pair with attestation (#626 Layer-3) for a security boundary. |

For the canonical full inventory — **107 advertised entries at `--profile full`** (106 callable "memory tools" plus the always-on `memory_capabilities` bootstrap, which is also listed in `Family::Meta` so `Profile::full().expected_tool_count()` **is** 106), matching the `GET /api/v1/tools/list` row above:

```bash
grep -oE 'crate::mcp::[a-z_]+::[A-Za-z]+Tool' src/mcp/registry.rs | sort -u | wc -l
```

The `registered_tools()` iterator in `src/mcp/registry.rs` is the source of truth, and `Profile::full().expected_tool_count()` in `src/profile.rs` is the SSOT the registry is pinned against (`profile_full_matches_registry_all` / `tool_names::ALL.len()`). See issue #862 for the 107-advertised-vs-106-callable disambiguation.

Default `--profile core` selects **7** family tools (`Profile::core().expected_tool_count()`), and `tools/list` then appends the always-on `memory_capabilities` (`profile::ALWAYS_ON_TOOLS`), so a `core` daemon advertises **8 entries on the wire**. Both numbers are correct and mean different things; cite the one you need.

The v0.8.0 net-new tools were the coordination families `memory_action_*`, `memory_lease_*`, `memory_signal_*`, `memory_checkpoint_*`, and `memory_routine_*`.

## See also

- `docs/USER_GUIDE.md` — MCP tool reference (parallel to this HTTP doc).
- `sdk/typescript/README.md` — TypeScript SDK using these endpoints.
- `sdk/python/README.md` — Python sync + async SDK.
- `docs/CLI_REFERENCE.md` — corresponding CLI surface.
- `docs/SECURITY.md` — API key + mTLS + governance.
- `docs/TROUBLESHOOTING.md` — common error scenarios.


### Authenticated health monitoring (v1)

`GET /api/v1/monitoring/status` returns versioned, metadata-only JSON;
`GET /api/v1/monitoring/metrics` returns standard Prometheus exposition. Both
require the daemon's native TLS and existing enrolled-key or bound mTLS
authentication (the operator key also works). `[monitoring]` assigns ordinary
principals a health-only scope enforced before all route dispatch. See the
[health monitoring contract](HEALTH-MONITORING.md) for enrollment, fields,
privacy, unavailable audit signals and the storage-boundary follow-up #3672.

## Write receipt durability (#3555)

Write receipts for HTTP create, update, bulk, capture/replay and sync push,
MCP store/update/capture, and CLI store/update/capture include these top-level fields:

| Field | Meaning |
| --- | --- |
| `durability_class` | `local-only`, `quorum W-of-N`, or `replicated+backup` |
| `fsync` | Observed local commit flush cadence; independent of replica count |
| `quorum_acks` | Actual distinct acknowledgements including the local commit, when a quorum was established |
| `quorum_n` | Total configured replicas including the local node |
| `quorum_required` | Configured acknowledgement threshold for that operation |

For `quorum W-of-N`, W is the actual acknowledgement count at the successful
quorum verdict, not merely the configured threshold; for example,
`"durability_class": "quorum 2-of-3"`, `"quorum_acks": 2`, `"quorum_n": 3`.
The evidence belongs to this operation. A configured mesh, asynchronous fanout,
or a queued approval does not establish quorum durability for a memory.
Bulk commits keep the conservative `local-only` aggregate class because their
fanout can fail independently for individual rows. Capture and sync receivers
acknowledge local writes; they do not wait for additional replication.
A replay reports the current local posture, not reconstructed historical evidence.

SQLite `NORMAL` writes report `local-only` with `fsync: per-checkpoint`;
`FULL` and `EXTRA` report `local-only` with `fsync: per-commit`.
PostgreSQL reads `fsync` and `synchronous_commit` from the active store pool;
local fsync with synchronous commits reports `per-commit`. With
`synchronous_commit=off`, it reports `asynchronous WAL flush`; with `fsync=off`,
it reports `never (OS write-back only)`. Native PostgreSQL standby configuration
alone does not establish an application-level W/N count.
Commit settings must remain stable across pooled writer connections during an
operation; a receipt is an observation of the active posture, not a settings lock.
A durability-observation or serialization error fails receipt production with
500; the response warns that the write may have completed, so callers must use their
usual idempotency key when reconciling the result.

An operator may explicitly set
`AI_MEMORY_BACKUP_POSTURE_ATTESTATION=attested` to attest that the replicated
installation has the required backup posture. Only a write with at least one
remote acknowledgement can then report `replicated+backup`. Unset or other
values never enable that class. The setting is a trusted operator posture
attestation, not a claim that a particular asynchronous backup already contains
this commit. The receipt retains the actual W/N counts alongside this class.
Local fsync settings alone never enable either replicated class.

The RPO and loss metric must be interpreted within the receipt's declared
class and local flush cadence. The generated mutating-surface structural test
is deferred to #3558, which owns the canonical inventory schema and generator.
