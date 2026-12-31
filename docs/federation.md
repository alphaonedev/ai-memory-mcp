---
layout: doc
---
# Federation hardening (mTLS + X-API-Key + peer attestation)

## Certified trust boundary (canonical)

> **This is the canonical statement of the federation trust boundary. Where it conflicts with anything else in this or any other federation document, this statement supersedes.**
>
> Peers are **authenticated but NOT trusted for integrity or authorization**: a peer must not write, link, approve, veto, or set governance outside its PeerScope. Peers **ARE trusted for confidentiality** of content routed to them: a receiving peer stores and can read that content in plaintext (see the [certification scope statement](compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262)). Isolation between mutually-distrusting tenants is achieved by **disjoint deployments**, not by cryptography and not by PeerScope. A peer you would not let read a namespace must not be federated that namespace.

> **Looking for zero-touch trust?** This document covers the
> **transport/identity hardening** layer — mTLS allowlist, X-API-Key, and
> the per-peer attestation JSON. The newer **CA-rooted, attestation-issued,
> short-lived credential** system that replaces O(N²) manual `.pub`
> enrollment with O(1) "trust the CA" is documented in
> **[`docs/federation-identity.md`](federation-identity.html)**.
> The two layers compose: mTLS is the transport boundary, zero-touch
> credentials are the application identity carried *inside* it.
>
> **Design scale envelope (derived topology ceiling).** The enrollment
> surface is O(1) in peer
> count, but *enrollment* is not the binding constraint — mesh topology
> is. The design claim is a **500–1000 agent cluster** (a derived
> topology ceiling, not a measured capacity), composed
> **modularly in 500-agent blocks**: scale past one cluster by adding
> independent clusters, never by growing one mesh.
>
> **PEER counts are now MEASURED; the AGENT figure is not.** A real
> enrolled full mesh has been measured at **N = 2, 5, 10, 25 and 50 peers
> on a SINGLE HOST** (multi-container, real TCP over a bridge, the shipped
> fail-closed attestation defaults, a fixed 1,000-memory corpus): every
> rung converged on every node, and the fan-out knee appears between
> N = 10 and N = 25 — where the ~50-peer guidance below already put it.
> The largest **CROSS-HOST** measured federation is still **2 nodes**.
> The **500–1000 agent** figure above remains a **derived topology
> ceiling, not a measured capacity**: no agent population of that size has
> been run. Numbers, methodology, host and limitations:
> [`bench/capacity-envelope-2921.md`](bench/capacity-envelope-2921.html)
> ([#2921](https://github.com/alphaonedev/ai-memory-mcp/issues/2921); the
> scope reset that retired the prior figure is
> [#2438](https://github.com/alphaonedev/ai-memory-mcp/issues/2438)). The
> peer-to-peer mesh model is the **wrong shape past ~50 peers** (see
> §"Multi-peer scaling guidance" below, which has said so since v0.7.0).
> A previous revision of this paragraph advertised "1 to ~1,000,000
> agents"; that figure was three orders of magnitude beyond anything
> this document's own topology tables support and is retired
> ([#2438](https://github.com/alphaonedev/ai-memory-mcp/issues/2438)).

v0.7.0 hardens the v0.6.x federation surface with three concurrent
authentication layers and three new `AI_MEMORY_FED_*` env vars. Peers
that don't satisfy every configured layer cannot push or fan-out into
the local store.

- **Code paths:** [`src/federation/mod.rs`](../crates/ai-memory-federation/src/lib.rs),
  [`src/federation/peer.rs`](../crates/ai-memory-federation/src/peer.rs),
  [`src/federation/peer_attestation.rs`](../crates/ai-memory-federation/src/peer_attestation.rs),
  [`src/federation/quorum.rs`](../crates/ai-memory-federation/src/quorum.rs),
  [`src/federation/receive.rs`](../crates/ai-memory-federation/src/receive/mod.rs),
  [`src/federation/sync.rs`](../crates/ai-memory-federation/src/sync/mod.rs),
  [`src/federation/push_dlq.rs`](../crates/ai-memory-federation/src/push_dlq/mod.rs),
  [`src/federation/vector_clock.rs`](../crates/ai-memory-federation/src/vector_clock.rs),
  [`src/federation/reflection_bookkeeping.rs`](../crates/ai-memory-federation/src/reflection_bookkeeping.rs).
- **Issue trail:** [#238](https://github.com/alphaonedev/ai-memory-mcp/issues/238),
  [#239](https://github.com/alphaonedev/ai-memory-mcp/issues/239),
  [#318](https://github.com/alphaonedev/ai-memory-mcp/issues/318),
  v0.7.0 security-hardening sweep.

## Current defaults and boot posture (#3582)

Peer **key enrollment**, per-message Ed25519 signatures and nonce freshness
are required by default. Enrollment establishes identity; it does not grant
namespace authority. `AI_MEMORY_FED_PEER_ATTESTATION` is the separate JSON
map of peer authorship and namespace permissions. Although unset by default,
that map is needed for scoped replication: the default-on
`AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` refuses inbound writes when
no allowlist exists. This applies to SQLite and PostgreSQL, including
catchup acceptance, by-id operations, pending decisions and namespace metadata.

| Configuration | Standard | `asi-hard` |
|---|---|---|
| Explicit peers configured; allowlist absent | Boot WARN; default namespace requirement refuses writes | Boot refused |
| Invalid allowlist, even without peers | Boot WARN; inbound replication refused | Boot refused |
| Valid empty allowlist `{}` | Boot accepted; inbound replication refused | Same |
| Shared identity key enrollment present or unreadable, with no allowlist configured | Boot WARN only | Boot WARN only |
| Valid, nonempty allowlist | Boot accepted; every operation still needs its peer scope and other checks | Same scope checks; hard floors enforced |
| Allowlist absent; explicit `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0` | Legacy namespace opt-out; configured peers still produce the WARN | Refused: the hard profile forbids this override |

The Standard opt-out changes the namespace requirement only. It does not
remove identity, signature, nonce or other authorization checks. With a
configured allowlist, anonymous or unlisted peers remain refused even at
`=0`, and a declared nonempty namespace scope remains enforced. Empty or
malformed configured maps never become the absent-map opt-out.

“Peers configured” includes a nonempty `serve --quorum-peers` or
`sync-daemon --peers` list, regardless of `quorum_writes`, plus inbound peer
fingerprints, certificate bindings and trusted credential issuers. An explicit listener
`--mtls-allowlist` also counts as configured intent; the existing TLS loader
still validates the file. The boot observer reads public configuration only.
Unreadable explicit federation bindings warn under Standard and refuse `asi-hard`
boot. Shared public-key enrollment (including slashed agent IDs) is a separate
observation: local agents also use this directory, so presence or read errors
only warn in both postures. Receive authorization remains fail-closed.

Ordinary `ai-memory doctor` remains runnable under this peer-allowlist boot
refusal in either posture, with a **Federation peer authorization** section.
Local doctor observes inbound configuration directly and marks outbound peer
lists and listener mTLS argv **unobservable from this process**. Remote doctor
uses the daemon's capabilities snapshot. The existing
`doctor --posture enterprise-federation` report is unchanged.

### Capabilities boot snapshot

HTTP `/api/v1/capabilities` and MCP `memory_capabilities` v2/v3 expose the
optional `federation_security` object, shared by SQLite and PostgreSQL. It
contains `security_posture`, `outbound_peers`, `inbound_bindings`,
`inbound_enrollment`, `listener_mtls`, `peer_allowlist`, `verdict`, `key_enrollment_required`,
`require_push_namespace_scope` and `observation_errors`. Observations are
`present`, `absent` or `unobservable`; allowlist status is `absent`,
`configured_empty`, `invalid` or `configured`. Verdicts are `no_peers_observed`,
`allowed`, `warning`, `refused` or `unobservable`.

This is the last completed **in-process boot evaluation**, not a live rescan
of enrolled keys and not a grant for any particular operation. Observation
errors remain relevant even with an `allowed` verdict: `asi-hard` refuses
boot on unreadable explicit federation configuration. Shared enrollment
read errors remain warnings. The report contains no peer IDs, paths or
key material. It is omitted when no boot evaluation exists, and v1 remains
unchanged; an absent field is not evidence of an allowed or peerless posture.

## The three auth layers

### Layer 1 — mTLS allowlist (transport)

```bash
ai-memory serve --tls-cert /etc/ai-memory/server.crt \
                --tls-key  /etc/ai-memory/server.key \
                --mtls-allowlist /etc/ai-memory/peer-fingerprints.allow
```

The allowlist file is a newline-delimited set of SHA-256
fingerprints in hex with optional `:` separators, `#` line comments,
and trailing inline comments after the fingerprint
([`src/tls.rs::load_fingerprint_allowlist`](../src/tls.rs)). Peers without a listed cert
**cannot open the TCP connection** — the TLS handshake fails before
any HTTP layer code runs.

### Layer 2 — X-API-Key (application)

Set the `api_key` field in `config.toml` (`serve` has no `--api-key`
flag):

```toml
api_key = "…"   # e.g. contents of /etc/ai-memory/api.key
```

A non-loopback `serve` bind (any `--host` other than
`127.0.0.1` / `::1` / `localhost`) **refuses to start unless `api_key`
is set**. This bind guard (v0.7.0 fix campaign S5-C1,
[`daemon_runtime::api_key_bind_guard`](../src/daemon_runtime.rs)) is
**independent of mTLS** and of the stricter `AI_MEMORY_REQUIRE_API_KEY`
env: even behind an enforced mTLS allowlist, a keyless daemon bound to
`0.0.0.0` is refused to boot — a reverse proxy, `--network=host`
container, or socat forward can present loopback to the daemon while
exposing it off-host, so the loopback default alone is insufficient
([#1458](https://github.com/alphaonedev/ai-memory-mcp/issues/1458)).
Setting `AI_MEMORY_REQUIRE_API_KEY=1` hardens this further, mandating
`api_key` on **every** bind including loopback.

When set, every endpoint except `/api/v1/health` requires the
`X-API-Key` header — the **only** supported credential channel. (The
`?api_key=` query-parameter form is **no longer accepted** as of
v1.0.0 — [#2032](https://github.com/alphaonedev/ai-memory-mcp/issues/2032)
L1 removed it; a caller still on that path gets a `401` with no
fallback. Earlier revisions of this paragraph described the removal as
still upcoming. See
[#1574](https://github.com/alphaonedev/ai-memory-mcp/issues/1574) and
[`production-deployment.md` §3b](production-deployment.html).) When the
mTLS allowlist is enforced, the `/api/v1/sync/*` federation endpoints
bypass the API-key check ([#702](https://github.com/alphaonedev/ai-memory-mcp/issues/702)
— the peer has already cleared a stronger transport-layer gate, and
the downstream `X-Memory-Sig` requirement under
`AI_MEMORY_FED_REQUIRE_SIG=1` binds the claimed peer-id to an
enrolled key); all non-federation surfaces still require the key.

Pinned by [`tests/federation_x_api_key.rs`](../tests/it_sqlite_federation/federation_x_api_key.rs).

### Layer 3 — Peer attestation (identity)

```bash
export AI_MEMORY_FED_PEER_ATTESTATION='{
  "peer-node-1": {
    "allowed_sender_agent_ids": ["ai:peer-node-1@host", "alice"],
    "allowed_namespaces": ["public/*", "shared/team-x/**"]
  },
  "peer-node-2": {
    "allowed_namespaces": ["public/*"]
  }
}'
```

The env var is a JSON object mapping a claimed peer-id (delivered on
the `x-peer-id` HTTP header) to a `PeerScope`
([`src/federation/peer_attestation.rs::PeerScope`](../crates/ai-memory-federation/src/peer_attestation.rs)).

- **`allowed_sender_agent_ids`** — exact strings (no glob) the peer
  may claim as `body.sender_agent_id` on `/sync/push`. Empty = peer
  may only author as itself (`body.sender_agent_id == peer-id`).
- **`allowed_namespaces`** — glob patterns matched against
  `Memory::namespace` on **the following lanes, and only these**: the
  `/sync/since` pull projection, the `/sync/push` `deletions[]` lane
  (#1934), the `/sync/push` `memories[]` WRITE lane plus its
  `archives[]` / `restores[]` siblings (#2447), the `/sync/push`
  GOVERNANCE lanes `pendings[]` + `pending_decisions[]` (#2478), and —
  since #2479 — the `/sync/push` GOVERNANCE-STANDARD lanes
  `namespace_meta[]` + `namespace_meta_clears[]`.

  On the governance lanes the subject is not one namespace but the UNION
  of every namespace the approved action's execution would touch, because
  `db::execute_pending_action` never reads the pending row's own declared
  `namespace`: the payload's `namespace` (store / reflect), the payload's
  `to_namespace` (promote — that arm CLONES, so the destination is a
  write), and the STORED namespace of `memory_id` (delete / promote) and
  of every `source_ids[i]` (reflect writes a `reflects_on` edge onto each
  source). ALL must match. `*` = single segment, `**` = any suffix
  (`**` is an unconditional allow-all, and is the supported way to
  declare a deliberately unscoped peer). Empty = default-deny on every
  lane: the peer may not pull, delete, or write any rows.

  On the governance-STANDARD lanes the subject is the row's own
  `namespace` **and** its declared `parent_namespace`: the parent is
  persisted into the chain `build_namespace_chain` walks, which is what
  `resolve_governance_policy` consumes, so it changes which OTHER
  namespace's policy governs **by reference** rather than by value. Two
  properties are worth knowing before you configure a scope around this.
  First, that parent link is consulted only on the ROOT `/` segment of a
  queried namespace, so a parent stored on `a/b` is inert for `a/b`'s own
  chain, and a parent of literal `*` is inert too (the walk skips it) yet
  is still gated — if a refusal names one, drop the redundant field, since
  the global standard is already in every chain. Second, a standard bound
  at an ANCESTOR still supplies the DEFAULT policy of its descendants:
  `resolve_governance_policy` walks leaf-first and returns the first level
  carrying a policy, so a peer scoped exactly `["secure"]` governs every
  `secure/**` namespace that carries none of its own. Scope a peer to the
  namespaces whose GOVERNANCE you intend it to set, not merely the ones
  whose rows you intend it to write.

  With a configured allowlist, the literal global standard `*` is a special
  case: it is the substrate-wide default that `build_namespace_chain` prepends to EVERY
  namespace's chain, so a `namespace_meta` row on it is refused unless the
  peer declared `**`. Note this is NOT the same as a scope of `["*"]` —
  that pattern means "any TOP-LEVEL namespace" (#1902), and it would
  otherwise glob-match the literal key `"*"` and hand the peer governance
  authority over deep namespaces it may not write (#2479 Amendment E).

  On the write lane BOTH the inbound row's claimed `namespace` AND the
  stored namespace of any existing local row with the same `id` must
  match, because `merge_memory` resolves `namespace` by last-writer-wins
  — without the second check a peer could relocate a row out of a
  namespace it was denied by pushing that row's id under an in-scope
  namespace. A declared nonempty scope is always enforced. The default-on
  `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` also refuses an absent
  allowlist or an enrolled peer with no namespaces. See env row 147 in
  `docs/reference/ARCHITECTURE_REFERENCE.md` and the Standard opt-out contract above.

> ✅ **Inbound write lanes are namespace-confined.**
> Every inbound write lane routes through the shared
> by-id / by-namespace choke in `federation::receive_auth`:
> `/sync/push` `memories[]`, `links[]` (source AND target stored
> namespace, [#2489](https://github.com/alphaonedev/ai-memory-mcp/issues/2489)),
> `signals[]` (claimed namespace, #2489), `deletions[]`, `archives[]`,
> `restores[]`, `action_transitions[]`, `checkpoints[]`,
> `namespace_meta`, and the catchup pull-accept path
> (`src/federation/receive.rs::catchup_memory_namespace_authorized`,
> [#2480](https://github.com/alphaonedev/ai-memory-mcp/issues/2480);
> the stored-namespace probe on that pull path landed with
> [#3195](https://github.com/alphaonedev/ai-memory-mcp/issues/3195) —
> before it the helper passed `existing_namespace: None`, so the pull
> lane checked only the CLAIMED namespace). On the pull path the probe
> (`MemoryStore::namespace_by_id`, the scalar projection) runs whenever
> Layer 1 is armed for that peer; a probe error skips the row AND halts
> the catch-up watermark so the row is re-pulled, and a scope refusal
> skips the row and also halts the watermark (#3233).
> An endpoint whose namespace cannot be resolved is REFUSED, not
> admitted under a scoped posture. With no allowlist, the default namespace
> requirement refuses writes; only the explicit Standard `=0` opt-out
> retains legacy namespace acceptance. `CallerContext::for_admin(FEDERATION_CATCHUP)`
> still bypasses SAL *visibility* so a peer snapshot can round-trip —
> the scope gate runs before it.

The attestation core is
[`peer_attestation::attest_sender`](../crates/ai-memory-federation/src/peer_attestation.rs)
on the inbound `/sync/push` path. On the outbound `/sync/since` path the
gate is the glob predicate
[`peer_attestation::namespace_allowed_test_glob`](../crates/ai-memory-federation/src/peer_attestation.rs),
which `src/handlers/federation_sync_since.rs` calls **inline** — note it
does *not* go through the sibling `namespace_allowed`, which earlier
revisions of this document named here. Behaviour is equivalent; the
pointer was wrong. Both are pure functions over operator-configured
allowlist rows; both default-deny.

A peer without an `x-peer-id` header is rejected with
`peer_id_header_missing` unless one of the bypass envs is set. A peer
that claims a `body.sender_agent_id` not in its allowlist is rejected
with `sender_agent_id_mismatch`.

Pinned by [`tests/federation_b2_hardening.rs`](../tests/it_sqlite_federation/federation_b2_hardening.rs),
[`tests/g_issue_238_sender_attestation.rs`](../tests/it_timing_exclusive/g_issue_238_sender_attestation.rs),
[`tests/g_issue_239_sync_scope.rs`](../tests/it_sqlite_federation/g_issue_239_sync_scope.rs).

## Three new env vars

| Var | Default | Effect |
|---|---|---|
| `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` | unset → every peer denied | Sender-side per-peer namespace scope (#9996): JSON keyed by peer URL, `{"allowed_namespaces":[...]}` per peer. A peer with no key is sent nothing on any outbound path; `["**"]` is the explicit all-scope and fails `doctor --posture enterprise-federation`. Malformed or unknown keys refuse boot. |
| `AI_MEMORY_FED_QUORUM_PEERS` | unset | The one shared source of the peer list under the enterprise-federation posture (#10059): comma-separated https peer URLs, the exact `--quorum-peers` / `--peers` value. With the posture armed, `serve` and `sync-daemon` refuse boot when it is absent or names a different peer set than the flag, and `doctor --posture enterprise-federation` check #23 judges the outbound scope against it. Outside the posture it is not read. |
| `AI_MEMORY_FED_PEER_ATTESTATION` | unset → empty allowlist | When set to JSON, populates the per-peer `PeerScope` allowlist. Unset = absent authorization: default-deny on `/sync/since` and default-required inbound writes. With configured peers, Standard warns and `asi-hard` refuses boot. Key enrollment is separate. |
| `AI_MEMORY_FED_SYNC_TRUST_PEER` | unset (deny) | When set to `"1"`, widens "no scope row" cases on `/sync/since` to legacy full-dump behavior. Once a scope row exists for a peer, its namespace list is the authoritative gate and the bypass is ignored. |
| `AI_MEMORY_FED_TRUST_BODY_AGENT_ID` | unset (deny) | When set to `"1"`, the substrate trusts the wire body's `agent_id` claim instead of the authenticated peer-id. Default: header wins. |

Constants: the `*_ENV` consts in [`src/federation/peer_attestation.rs`](../crates/ai-memory-federation/src/peer_attestation.rs)
(`PEER_ATTESTATION_ENV`, `TRUST_BODY_AGENT_ID_ENV`, `SYNC_TRUST_PEER_ENV`).

The default posture is **strict**: an inbound write from an authenticated
peer is treated as the peer's write, not as the underlying agent's
write, unless the operator explicitly opts in to the peer's claim via
the two `TRUST_*` flags. Bypass detection:
`trust_body_agent_id_bypass()` /
`sync_trust_peer_bypass()` at
[`src/federation/peer_attestation.rs`](../crates/ai-memory-federation/src/peer_attestation.rs).

A malformed `AI_MEMORY_FED_PEER_ATTESTATION` JSON value is treated as
configured-but-empty (default-deny), with a `tracing::warn!`
([`peer_attestation::PeerAttestationConfig::from_env`](../crates/ai-memory-federation/src/peer_attestation.rs)).
It cannot activate the absent-map opt-out. With peers configured, Standard
warns at boot and `asi-hard` refuses boot, as for an empty map.

## v0.8.0 hardening additions

v0.8.0 extends the v0.7.0 transport/identity layer above with five
inbound-write and one outbound-transport security mechanisms. The
v0.7.0 envelope gates (`AI_MEMORY_FED_REQUIRE_SIG`, default `1`, #791;
`AI_MEMORY_FED_REQUIRE_NONCE`, default `1`, #922) still gate every push
independently — these are layered on top.

- **Peer-enrollment secure default flipped ON
  ([#1789](https://github.com/alphaonedev/ai-memory-mcp/issues/1789)).**
  `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT` now defaults to **strict** at
  v0.8.0: UNSET — or any non-falsy value — refuses an `X-Peer-Id`
  without an enrolled Ed25519 key (`401 peer_not_enrolled`) on both
  `/sync/push` and `/sync/since`. Since #3204 every federation refusal
  body carries a closed-set `note` that names WHAT was refused and never
  the knob that disables the control; the operator remediation (the
  `AI_MEMORY_FED_*` opt-outs) rides the refusal-site WARN as its
  `remediation` field. An explicit falsy value
  (`0`/`false`/`no`/`off`, case-insensitive, trimmed) reverts to the
  v0.7.x permissive posture. At v0.7.0 (#1088) this defaulted OFF and
  only `1`/`true` opted in. The companion rollout opt-out
  `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` (default `false`) is now
  **wired**: when truthy (`1`/`true`/`yes`/`on`) it accepts unenrolled
  peers on the same arm even though enrollment is required — the
  combined gate is `require_peer_enrollment_enabled() &&
  !allow_unenrolled_peers_enabled()`
  ([`src/handlers/federation_signing_check.rs`](../crates/ai-memory-http/src/federation_signing_check.rs)).

- **Inbound action-transition signature gate
  ([#1718](https://github.com/alphaonedev/ai-memory-mcp/issues/1718)).**
  `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG` (default `1`, **fail-closed**)
  gates the `action_transitions` subcollection on `/sync/push`. A
  coordination-action transition is an *authority-granting* write
  (complete/abandon an action, claim/release a lease), so an inbound
  transition is applied only when its Ed25519 signature verifies
  against the attested actor's (`claimed_by`) locally-**enrolled** key
  AND a best-effort local lease-holder check does not conflict.
  Unsigned / non-enrolled transitions are refused; a **forged**
  signature is rejected **unconditionally** regardless of this knob.
  Set falsy (`0`/`false`/`no`/`off`) for a heterogeneous-rollout
  window. Decision function:
  [`src/federation/receive_auth.rs::authorize_remote_transition`](../crates/ai-memory-federation/src/receive_auth/mod.rs).

- **Inbound checkpoint-resolution signature gate — FED-RQ-01
  ([#1936](https://github.com/alphaonedev/ai-memory-mcp/issues/1936)).**
  `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` (default `1`, **fail-closed**)
  gates the `checkpoints` subcollection on `/sync/push`. A resolved
  commit-checkpoint is an *authority-granting* write — the
  separation-of-duties freeze anchor (who resolved this coordination
  gate, to what verdict, when) that the epoch-apply verify-only consumer
  ([#1878](https://github.com/alphaonedev/ai-memory-mcp/issues/1878))
  later trusts — so it shares the authority-lane posture of the
  action-transition gate, NOT the permissive data-lane default. An
  inbound resolution is applied only when its Ed25519 resolution
  signature verifies against the resolver's (`resolved_by`)
  locally-**enrolled** key (never the wire `resolver_pubkey`). Unsigned /
  non-enrolled resolutions are refused; a **forged** signature is
  rejected **unconditionally** regardless of this knob. Set falsy
  (`0`/`false`/`no`/`off`) for a heterogeneous-rollout window. The
  receiver NEVER re-signs (the v0.8.0 local-substrate rule); the sender's
  attestation is persisted verbatim. Application is idempotent under a
  **first-resolution-wins** rule: a checkpoint already resolved locally
  with a *different* resolution is a per-item conflict (local kept,
  counted `checkpoints_conflicted`), never a batch drop. That rule holds
  **under concurrency** too
  ([#2396](https://github.com/alphaonedev/ai-memory-mcp/issues/2396)):
  the pending→resolved write is a compare-and-swap on `state`
  (`… WHERE id = ? AND state = 'pending'`) and the no-local-row arm treats
  a losing INSERT as the same disposition, so a concurrent local resolve
  or second inbound resolution can never overwrite an already-committed
  authority-lane verdict — the loser is reported as a conflict. The
  `EpochAdvance` epoch-freeze checkpoint rides this transport (ROADMAP
  §25.2). Decision function:
  [`src/federation/receive_auth.rs::authorize_remote_checkpoint_resolution`](../crates/ai-memory-federation/src/receive_auth/mod.rs);
  apply: `src/checkpoints/mod.rs::apply_inbound_resolution`. A
  postgres-backed receiver applies inbound resolutions through the SAL
  method `MemoryStore::apply_remote_checkpoint_resolution`
  ([#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075)),
  under the same authorization, signature and first-resolution-wins checks;
  the lane is no longer reported as `unsupported_on_postgres`.

- **Per-transition replay nonce
  ([#1805](https://github.com/alphaonedev/ai-memory-mcp/issues/1805)).**
  The signed transition nonce is claimed durably in the v103
  `federation_nonce_claims` table, under the same verifying-key namespace as
  the envelope nonce, and a replay is refused, closing the gap
  where a captured signed op re-wrapped in a fresh envelope could
  replay through the CAS on a cyclic/ABA edge. Empty nonce (unsigned
  op) is not gated. Wired on both the sqlite inline and postgres
  `/sync/push` paths.

- **Per-write content attestation + sender EMIT
  ([#1464](https://github.com/alphaonedev/ai-memory-mcp/issues/1464),
  [#1801→#1954](https://github.com/alphaonedev/ai-memory-mcp/issues/1954)).**
  `AI_MEMORY_FED_REQUIRE_WRITE_SIG` gates the *data* lane — relayed
  memories. **As of v1.0.0 the secure default is `1` (REQUIRED)** — the
  compiled const `FED_REQUIRE_WRITE_SIG_DEFAULT` flipped `false → true`
  (federation inbound is the network surface, ruling `9e9c3cf2`
  condition 7; the v0.10.0 WARN cycle shipped the heads-up). An explicit
  `AI_MEMORY_FED_REQUIRE_WRITE_SIG=0` (or any falsy token) is the
  **staged-rollout bridge** back to the permissive accept-and-flag
  posture (unsigned relayed write → `attest_level=claimed`) while peers
  enroll author keys. The author's signature is **EMITTED at STORE
  time**: the authoring node persists the detached Ed25519 signature into
  `metadata.write_signature` over the #626 `SignableWrite` envelope
  (`agent_id + namespace + title + kind + created_at + sha256(content)`) —
  a relaying node NEVER re-signs a third-party attribution (that would
  forge a signature that fails against the author's enrolled key), so the
  origin signature propagates verbatim across every hop and re-verifies
  at the receiver, upgrading the row to `attest_level=agent_attested`. A
  **forged** signature is rejected unconditionally. Under the flip a
  HONORED third-party relayed claim (`attribute_agent != sender`) without
  a valid signature is refused; self-authored relays stay faith-based.
  **Multi-hop propagation of third-party content therefore requires the
  ORIGIN author's Ed25519 key enrolled at EACH receiving node** (TOFU key
  distribution + a promoted typed wire field are DEFERRED to v1.x); a
  refusal for a missing/unenrolled author key emits an actionable WARN
  plus the DLQ cause `unenrolled_author_strict`. The secret-screen redact
  is folded in BEFORE signing so the signed bytes equal the persisted
  bytes. Gate + EMIT:
  [`src/federation/receive_auth.rs::require_write_sig_enabled`](../crates/ai-memory-federation/src/receive_auth/mod.rs),
  `src/identity/attest.rs::persist_write_signature`,
  `src/federation/inbound_attest.rs::apply_inbound_write_attestation`.

- **Outbound peer server-cert pinning
  ([#1678](https://github.com/alphaonedev/ai-memory-mcp/issues/1678)).**
  `AI_MEMORY_FED_PEER_FINGERPRINTS` (path; unset ⇒ pinning OFF) is the
  OUTBOUND mirror of the inbound `--mtls-allowlist`: one
  `<host> <sha256-hex>` per line (optional `sha256:` marker, `:`
  separators, `#` comments; a host may repeat for rotation). Pinned
  hosts are verified PIN-ONLY by SHA-256(DER) keyed per SNI host (the
  SSH `known_hosts` model), layered on top of the real rustls
  handshake-signature check. **BOTH outbound client paths — the daemon
  quorum client (`src/federation/peer.rs`) AND the `ai-memory sync` CLI
  (`src/cli/sync.rs::build_sync_client`) — call the SAME builder,
  `tls::build_rustls_pinning_client_config`, which hardcodes
  `UnpinnedHostPolicy::Reject`, so an unpinned host is REFUSED
  (fail-closed) on either path. `select_sync_tls_mode` returns
  `SyncTlsMode::Pinning` unconditionally once a pin file is present, so
  `--quorum-ca-cert` / `--ca-cert` is NOT consulted on a pinned run.**
  There is no "mixed-mode rollout": once you set the pin file, EVERY
  peer must be pinned, and a partial pin file is a **fail-closed
  outage**, not a gradual rollout. Earlier revisions of this paragraph
  described the CLI-sync path as the looser half of a mixed-mode
  rollout (first "accept-any", then "falls through to CA validation");
  both were wrong — the `UnpinnedHostPolicy::AcceptAny` variant still
  exists but has no production construction site since #1794. An
  empty-but-present file is a fail-closed parse error.
  [`src/tls.rs`](../src/tls.rs) (`FED_PEER_FINGERPRINTS_ENV`,
  `FingerprintPinServerVerifier`).

- **Outbound server-cert verification is fail-closed
  ([#2448](https://github.com/alphaonedev/ai-memory-mcp/issues/2448)).**
  Federation replicates **plaintext** memory content (it is NOT
  end-to-end encrypted; see the [certification scope statement](compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262)), so
  an unverified peer *server* certificate is a direct content-disclosure
  surface for an adversary in DNS or BGP position. The mTLS control cuts
  the other way: the peer fingerprint-pinning **our** client cert
  protects the *peer* from an impostor *client*; it does not protect
  *us* from an impostor *server*.

  Precedence on the outbound path is **pinning > accept-any >
  CA-validate**, with CA-validate the default. The accept-any arm is
  reachable only when the operator supplies **all four** of:
  `--insecure-skip-server-verify`, `--client-cert`, `--client-key`, and
  an explicit falsy `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY`
  (`0`/`false`/`no`/`off`). With the env var unset — the default — the
  flag is REFUSED at daemon boot with an error naming `--ca-cert` and
  `AI_MEMORY_FED_PEER_FINGERPRINTS` as the fixes. Under the `asi-hard`
  security posture the knob is pinned to `1`, so the escape hatch itself
  is no-disable there.
  [`src/tls.rs`](../src/tls.rs)
  (`FED_REQUIRE_SERVER_VERIFY_ENV`, `server_verify_required`,
  `select_sync_tls_mode`), `src/cli/sync.rs::build_sync_client`.

- **Push-DLQ depth alert + receive-quota narrowing
  ([#1544](https://github.com/alphaonedev/ai-memory-mcp/issues/1544)).**
  See the DLQ paragraph in the runbook below.

## v1.0.0 federation knobs (additional)

Three more federation knobs ship at v1.0.0 beyond the v0.7/v0.8 set
above. The certified `docs/deploy/enterprise-federation.env` profile
leaves all three at their secure defaults:

- **`AI_MEMORY_FED_REQUIRE_SIGNAL_SIG`** (**default `1`** at v1.0.0) —
  per-signal AUTHOR attestation on inbound relayed signals, the
  signal-subcollection sibling of `AI_MEMORY_FED_REQUIRE_WRITE_SIG`. An
  enrolled peer may otherwise relay a signal forged as any agent
  (CWE-346); truthy requires the signal to verify against `from_agent`'s
  locally-enrolled Ed25519 key. Also in
  [`federation-identity.md` §4](federation-identity.html) and
  [`docs/enterprise-deployment.md` §14.3](enterprise-deployment.html).
- **`AI_MEMORY_FED_REQUIRE_POLICY_CURRENT`** (**default `1`**) —
  cross-node governance-policy freshness gate: refuses an inbound push
  whose advertised `sender_policy_seq` is STRICTLY behind the local
  committed policy with `409 stale_policy_version`. Fail-closed only for
  a *detected*-stale epoch; an absent / undeterminable epoch is accepted
  (fail-open by design), so it never hard-refuses a peer that does not
  advertise. See [`docs/enterprise-deployment.md`
  §14.3](enterprise-deployment.html). The certified
  `enterprise-federation.env` pins it explicitly (#2911) so an
  operator's `=0` cannot silently escape the certified set.
- **`AI_MEMORY_FED_CERT_PEER_BINDING`** (default `warn`) +
  **`AI_MEMORY_FED_CERT_PEER_BINDING_MAP`** (path; unset) — the INBOUND
  mTLS client-cert ↔ `x-peer-id` cross-check, the compensating control
  for an `AI_MEMORY_FED_REQUIRE_SIG=0` window. The map file binds each
  pinned client-cert SHA-256 fingerprint to the one `x-peer-id` it may
  assert (`<sha256-hex> <peer-id>` per line, same operator-declares-the-pin
  model as the outbound `AI_MEMORY_FED_PEER_FINGERPRINTS`); `warn` logs a
  mismatch, `enforce` refuses it `401 peer_id_cert_mismatch`. Inert until
  the map is configured. Distinct from the OUTBOUND server-cert pinning
  `AI_MEMORY_FED_PEER_FINGERPRINTS` above — this binds the peer's CLIENT
  cert to its claimed identity.

### Outbound namespace scope (#9996)

**`AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`** (unset → every peer is sent
nothing) is the sender-side twin of `AI_MEMORY_FED_PEER_ATTESTATION`. It
uses the same entry shape and the same glob matcher:

```bash
export AI_MEMORY_FED_PEER_OUTBOUND_SCOPE='{
  "https://peer-a.example:9077": {"allowed_namespaces": ["team-x/*"]},
  "https://peer-b.example:9077": {"allowed_namespaces": ["shared", "ops/*"]}
}'
```

- Each key is a configured `--quorum-peers` (or `sync-daemon --peers`)
  URL; it is keyed internally by the stable hashed peer id. A key that
  names no configured peer, two keys for one peer, a malformed value or
  an over-long pattern refuses boot.
- A peer with no key, or an empty list, is **denied**: no memory, link,
  deletion, archive, namespace-meta or checkpoint item is sent to it on
  any path (fan-out, quorum write, bulk catch-up, DLQ replay, the
  sync-daemon push, erasure outbox). `["**"]` is the explicit all-scope.
- Every path re-admits the body at send time, so a row queued before a
  scope was narrowed is never sent outside the current scope. A refused
  DLQ row is quarantined (cause label `outbound_scope` in
  `ai_memory_federation_push_dlq_quarantined_by_cause_total`); it is never
  deleted. The replay worker re-drives those rows once at each start, so
  widening the scope and restarting the daemon delivers the rows the new
  scope admits; the rest return to quarantine.
- The quorum denominator is the set of peers whose scope admits the
  write; when that set is smaller than the quorum minimum the write fails
  with the typed `outbound_scope` error, distinct from a timeout.
- Boot logs one WARN per unscoped peer. `doctor` shows a failing
  `outbound_scope.<peer id>` row per unscoped peer under every posture,
  and `doctor --posture enterprise-federation` check #23 fails on an
  unscoped peer or an explicit `**` scope.
- Under the enterprise-federation posture the peer list comes from ONE
  shared source, `AI_MEMORY_FED_QUORUM_PEERS` (#10059), which `serve`,
  `sync-daemon` and a fresh `doctor --posture` parse with the same
  function. The daemon refuses boot when the key is absent, malformed or
  names a different peer set than `--quorum-peers` / `--peers`, or when a
  scope key names no peer of it. A bound boot prints
  `federation shared source bound: <n> peer(s), digest sha256:<hex>`, and
  check #23 prints the same digest: the row proves the boot configuration
  the daemon is bound to, and an edit applies only after a restart. The
  digest carries no credential. A fresh doctor without the posture signal
  FAILs check #23.
- The flag matches the key, and the digest is taken, over the binding
  key (#10065): per peer, the URL the daemon dials (the peer URL with
  trailing slashes trimmed plus `/api/v1/sync/push`, with the scheme and
  host lowercased and a default port dropped; the path and userinfo keep
  their case), its outbound patterns as a sorted set without repeats (or
  deny) and its `peer_ids` as a sorted set. A flag that differs only in
  path or userinfo case, or that lists a peer twice, is a different peer
  set; reordered or repeated patterns give the same digest; a `peer_ids`
  change gives a different one. A divergence refusal names the flag of
  the entry point: `--quorum-peers` for `serve`, `--peers` for
  `sync-daemon`.
- **Upgrade note (#10059).** A deployment that ran under the
  enterprise-federation posture with `--quorum-peers` alone must set
  `AI_MEMORY_FED_QUORUM_PEERS` to the same comma-separated value before
  upgrading, or the daemon refuses boot with a message that names the key
  and the fix. Outside the posture nothing changes.
- Items left out are counted per peer and namespace in
  `ai_memory_federation_outbound_scope_filtered_total{peer_id,namespace}`
  (Prometheus `/metrics`) and in the capabilities `federation_security`
  report. The `/sync/since` serve-side filter counts into the same
  series, under the configured peer id of the entry that scoped the pull.
- `/sync/since` (the pull) is scoped the same way (#10037). An entry may
  name `"peer_ids": ["ai:peer-b"]`, the authenticated ids that pull under
  it. The pulling peer is the id bound to its mTLS client certificate,
  else an `X-Peer-Id` whose `X-Memory-Sig` verified against its enrolled
  key (`AI_MEMORY_FED_REQUIRE_SIG`, default on); a bare header selects
  nothing. An unauthenticated pull or an id no entry names gets an empty
  page with `scope_status: "outbound_scope_deny"`. A served row must pass
  both this scope and `AI_MEMORY_FED_PEER_ATTESTATION`;
  `AI_MEMORY_FED_SYNC_TRUST_PEER=1` never widens the outbound scope. Peer labels are hashed ids, never URLs; namespace labels are
  cut at 128 bytes and the series set is capped at 1024 (`_overflow`).

## Federation subcollection coverage on a PostgreSQL receiver

The `/sync/push` receive funnel is **fully trait-covered** on a
PostgreSQL-backed receiver as of
[#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075). Every
subcollection — `memories[]`, `deletions[]`, `links[]`, `signals[]`,
`action_transitions[]`, `archives[]`, `restores[]`, `namespace_meta[]`,
`namespace_meta_clears[]`, `checkpoints[]`, `pendings[]` and
`pending_decisions[]` — round-trips through the `MemoryStore` trait with
sqlite-twin parity, so a heterogeneous federation converges instead of
stopping at whichever node happens to run postgres.

The load-bearing property is that the AUTHORIZATION is **shared, not
re-implemented**. Each lane calls the same `receive_auth` verdict the
sqlite funnel calls; the two backends differ only in HOW a stored value
is read (`db::*` vs the `MemoryStore` trait), never in what the answer
means. That is the #2488 lesson made structural: the federated delete
lane once broke in OPPOSITE directions on the two funnels precisely
because each carried its own copy of the gate.

- **`archives[]` / `restores[]`** — the #2447 by-id confinement on the
  row's STORED namespace, plus the #1848 / G30 forget-tombstone refusal
  on restore, so a peer still cannot undo a local forget.
- **`namespace_meta[]` / `namespace_meta_clears[]`** — the #2479 verdict
  including Amendment E's unconditional global-`*` refusal.
- **`checkpoints[]`** — the full FED-RQ-01
  ([#1936](https://github.com/alphaonedev/ai-memory-mcp/issues/1936))
  chain, so the `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG`
  ([#125](https://github.com/alphaonedev/ai-memory-mcp/issues/125))
  separation-of-duties binding holds on a PostgreSQL receiver: the
  resolver's attestation is verified against the resolver's
  locally-ENROLLED key (never the wire `resolver_pubkey`), the #2708
  claimed-AND-stored namespace confinement and the L5 reserved-anchor
  refusal both run, and the receiver NEVER re-signs — the sender's
  attestation is persisted verbatim under first-resolution-wins.
- **`pendings[]` / `pending_decisions[]`** — the #2529 status refusals,
  the #1920 authorship gate, the #2478 effect-namespace gate, the #3278
  payload screen, the hardened `approve_with_approver_type` on APPROVE
  and the #2532 scope gate plus #2720 decider rebinding on REJECT.

The `unsupported_on_postgres` response field is **retained and reports
0**. It is the honest, sender-visible non-ack counter, and a future
subcollection that ships without a postgres apply must report itself
there rather than being silently dropped — an unreported lane is exactly
the failure this counter exists to prevent.

## Quorum + vector clocks

v0.6.x quorum semantics are unchanged: W-of-N writes (default majority),
vector-clock CRDT-lite merge, mTLS allowlist between peers
([`src/federation/quorum.rs`](../crates/ai-memory-federation/src/quorum.rs),
[`src/federation/vector_clock.rs`](../crates/ai-memory-federation/src/vector_clock.rs)).
v0.7.0 adds reflection-aware bookkeeping
([`src/federation/reflection_bookkeeping.rs`](../crates/ai-memory-federation/src/reflection_bookkeeping.rs))
so federated reflection writes carry origin metadata that prevents
depth-cap laundering. `enforce_local_cap_on_derived`
([`src/federation/reflection_bookkeeping.rs`](../crates/ai-memory-federation/src/reflection_bookkeeping.rs))
refuses an inbound reflection memory whose derived depth exceeds the
local namespace cap, even if the sending peer's local cap is higher.

## Operator checklist

1. **Generate peer certs.** Use your CA of choice; export the
   SHA-256 fingerprint via
   `openssl x509 -in peer.crt -noout -fingerprint -sha256`.
   **Key format ([#3635](https://github.com/alphaonedev/ai-memory-mcp/issues/3635)).**
   The loader (`src/tls.rs::rustls_pki_pem_parse_private_key`) accepts a
   PKCS#8, PKCS#1 (RSA) or SEC1 PEM, but rustls signs only with an EC key on a
   NAMED curve. macOS's stock `openssl` is LibreSSL; its
   `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1` writes
   the curve with explicit parameters, and the daemon refuses that key at
   boot (`failed to build pinning rustls ClientConfig with client cert: …
   failed to parse private key as RSA, ECDSA, or EdDSA`). Re-encoding with
   `openssl pkcs8 -topk8` does not help — the explicit parameters survive.
   Generate with OpenSSL 3 and force the named-curve encoding:
```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -pkeyopt ec_param_enc:named_curve -nodes \
    -keyout peer.key -out peer.crt -days 365 -subj "/CN=peer-node-1"
```
   (a P-256 PKCS#8 key is about 241 bytes), or use an RSA or Ed25519 key.
2. **Populate `peer-fingerprints.allow`.** One fingerprint per line.
   Inline comments (`# label`) and `:` separators tolerated.
3. **Enroll each peer's Ed25519 signing key — REQUIRED under the
   default posture.** `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT` defaults
   to **strict** at v0.8.0+: an inbound `/sync/push` or `/sync/since`
   that carries an `x-peer-id` with **no locally-enrolled Ed25519 public
   key is rejected `401 peer_not_enrolled`** — the mTLS cert and the
   attestation JSON alone are NOT sufficient. Exchange each peer's public
   key out-of-band and import it into THIS daemon's key directory
   (`AI_MEMORY_KEY_DIR`), the same `identity import` step
   [`docs/enterprise-deployment.md` §8.4 / §8.6](enterprise-deployment.html)
   prescribe for a swarm — restated here so this checklist is a complete
   single turnkey path:
```bash
# On the peer (one-time, if it has no keypair): writes bob@host2.pub
# under its key dir.
ai-memory identity generate --agent-id bob@host2
# Exchange bob@host2.pub out-of-band, then on THIS receiving daemon:
ai-memory identity import --agent-id bob@host2 --pub bob@host2.pub
```
   `import` writes a public-only `<agent_id>.pub` (no private half); the
   receive path resolves it via
   [`identity::verify::lookup_peer_public_key`](../crates/ai-memory-security/src/identity/verify.rs).
   **Key-dir privacy ([#3198](https://github.com/alphaonedev/ai-memory-mcp/issues/3198)).**
   `AI_MEMORY_KEY_DIR` MUST be private: the daemon creates key
   directories `0700` and **refuses to load or save a keypair from a
   group- or world-writable key directory** (a `0o775` / `0o777` dir is
   rejected on the existence gate, on load, and on save; `0o755` is
   accepted, pinned by [`tests/key_dir_posture_3198.rs`](../tests/it_sqlite_auth_identity/key_dir_posture_3198.rs)).
   Keep the directory owner-only so a private signing key can never sit
   where another local user can read or replace it (`chmod 700`).
   The claimed `x-peer-id` MUST equal the enrolled `--agent-id`. During
   the key-exchange window the rollout escape hatch
   `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1` temporarily accepts
   unenrolled peers — flip it back to unset once every peer is enrolled.
   **Store directory must be owner-only (`0700`).** The deferred-audit
   spool beside the database refuses to open — and audit delivery fails
   CLOSED — when any ancestor directory is group- or world-writable without
   the sticky bit, or owned by another user
   (`deferred-audit spool ancestor permits untrusted rename: <dir>`). Run
   `chmod 0700` on the store directory before first boot.
4. **Author the peer attestation JSON and set
   `AI_MEMORY_FED_PEER_ATTESTATION`** on the receiving daemon's
   environment. Treat the file like a config blob, not a credential —
   the contents are operator-configured authorization, not
   authentication material.
5. **Leave the two `TRUST_*` flags unset** unless your peer mesh is
   under operator-level control (e.g., the in-tree integration tests
   set both — see
   [`src/handlers/tests.rs`](../crates/ai-memory-http/src/tests.rs) for the
   legacy-test bypass installation pattern).
6. **Verify — and know what the verification proves.** `/api/v1/health`
   is deliberately EXEMPT from the api-key layer (`api_key_auth` skips
   `HEALTH`) and its handler takes no `HeaderMap` at all, so it never
   reads `x-peer-id`. A 200 from
   `curl --cert peer.crt --key peer.key https://memory.prod/api/v1/health`
   therefore proves **TLS + mTLS only** — it says nothing about the API
   key or peer attestation. Earlier revisions of this step claimed it
   proved "TLS + mTLS + API key all aligned"; an operator following that
   got a green light for an auth stack that was never exercised.
   To verify the **full** stack, call a gated endpoint instead:
   `curl --cert peer.crt --key peer.key -H "X-API-Key: $KEY" \
   -H "x-peer-id: peer-node-1" https://memory.prod/api/v1/sync/since?since=...`
   — note that under an enforced mTLS posture `/api/v1/sync/*` **also**
   bypasses the api-key layer by design
   ([#702](https://github.com/alphaonedev/ai-memory-mcp/issues/702)), so
   to exercise the api-key layer specifically, use a NON-federation
   gated route such as `GET /api/v1/memories`.
7. **Watch** the daemon log for `peer_id_header_missing` /
   `sender_agent_id_mismatch` lines — those are real rejections.

## Tuning guidance (production deployment runbook)

**Per-peer connection limits.** mTLS allowlist size is bounded only
by the operator's discipline; in practice the substrate has been
exercised at 50-peer cells without measurable handshake overhead.
For >100 peers, consider front-ending with a TLS-terminating proxy
that itself enforces the allowlist (sidecar pattern) so the
ai-memory daemon doesn't carry the X.509 verification cost on every
fresh connection.

**Sync interval.** `spawn_catchup_loop`
([`src/federation/receive.rs`](../crates/ai-memory-federation/src/receive/mod.rs))
drives the periodic pull from peers; cadence is operator-set via
`--catchup-interval-secs` (default 30s) on the `FederationConfig`
([`federation::FederationConfig`](../crates/ai-memory-federation/src/lib.rs)).
For small meshes (2-5 peers, modest write volume), 30s is fine. For
large meshes, increase to 60-300s to spread the pull traffic.

**Quorum width.** There is no compiled majority default: bare
`ai-memory serve` defaults to `--quorum-writes 0` (federation off), and a
quorum-enabled deployment selects W explicitly. Majority
(`W = ceil((N+1)/2)` — the `QuorumPolicy::majority` convenience
constructor, [`src/replication.rs`](../src/replication.rs)) is the
recommended topology choice for partition-tolerance. For a regulated
deployment where every write must be witnessed by every peer (W = N),
configure explicitly — but be aware that any single-peer outage
becomes a write outage.

**Quorum timeout (WAN meshes).** The compiled default
`--quorum-timeout-ms 2000` assumes same-DC peers (one remote-ack RTT
~150-250 ms). Cross-region meshes need **5000-10000 ms**: the do-1461
3-region reference deploy (fra1↔nyc3↔sgp1) pins
`FED_QUORUM_TIMEOUT_MS=8000` (rationale in
`deploy/do-1461/provision/lib.sh`) because the synchronous ack must
cover a cross-continent round trip plus the receiver's commit work.
Receive-side embedding is **no longer part of that window**
([#1566](https://github.com/alphaonedev/ai-memory-mcp/issues/1566),
fixed under #1579 B1): the push payload ships the sender's embedding
vector inside the signed body (`embeddings` array — optional on the
wire, so older peers interoperate), a dim-matching receiver
validates + stores it directly, and any row without a usable shipped
vector is embedded by a background task **after** the ack (the pre-fix
behaviour embedded synchronously at ~1 s/row while holding the
receiver's DB lock). The signature attests the SENDER + transit
integrity, not that the vector is well-formed, so the receiver enforces
the value domain (#1584): a shipped vector with a non-finite component
is rejected (→ local re-embed) and a non-unit-norm vector is
L2-normalized before storage, so an enrolled peer cannot poison the
receiver's cosine ranking with a NaN or high-magnitude vector.
A too-tight deadline shows up as push `deadline_exceeded` → DLQ
([#1565](https://github.com/alphaonedev/ai-memory-mcp/issues/1565)).
Raising it is cheap: the write commits **locally first**, so a longer
remote-ack wait widens only the synchronous-durability gate on the
HTTP response — never the local commit — and async catch-up converges
the remaining peers regardless.

**Push DLQ + replay worker (Track D
[#933](https://github.com/alphaonedev/ai-memory-mcp/issues/933)).**
Per-peer fanout failures inside `broadcast_store_quorum` (peer
unreachable, or no Ack before the deadline) are submitted to the durable
retry queue as `federation_push_dlq` rows
([`src/federation/push_dlq.rs`](../crates/ai-memory-federation/src/push_dlq/mod.rs);
schema v48). If that enqueue itself fails, the failure is logged
(`land_push_failures`, `src/federation/sync.rs`) and durable retry is not
guaranteed for that peer. A replay worker
(`spawn_replay_federation_push_dlq`) is spawned alongside the catchup
loop at the same cadence (`--catchup-interval-secs`, default 30s; `0`
disables both the catch-up loop and this replay worker, so persisted rows
are retried only while replay is enabled); it
re-POSTs the originally captured payload via `post_once` and stamps
`replayed_at` on Ack. The per-tick batch is adaptive (#1579 B5):
`min(backlog, cap)` with a floor of 64, where the cap defaults to
2048 and is operator-tunable via `AI_MEMORY_FED_DLQ_REPLAY_MAX_BATCH`
— a bulk backlog drains at thousands of rows/min instead of the
historical fixed-64 ceiling (128 rows/min/peer). Replay POSTs reuse
the daemon's pooled per-peer connections (5-minute idle pool + 60 s
TCP keepalive on the shared federation client), so a drain pays one
TLS handshake per peer, not one per row. Retries are bounded: after
`MAX_REPLAY_ATTEMPTS = 100` (~50 min at the default tick) a row is
**quarantined** — the take query excludes it
([#1578](https://github.com/alphaonedev/ai-memory-mcp/issues/1578))
so it cannot wedge the queue or amplify against a dead peer, and the
`ai_memory_federation_push_dlq_quarantined_total` counter plus the
`ai_memory_federation_push_dlq_depth` gauge are the operator alert
surface. **v0.8.0 [#1544](https://github.com/alphaonedev/ai-memory-mcp/issues/1544)**
adds an edge-triggered depth WARN: `AI_MEMORY_FED_DLQ_DEPTH_WARN_THRESHOLD`
(default `1000`) fires one `WARN` when the pending-DLQ backlog crosses
UP through the threshold and one `INFO` on recovery below it (never
per-tick), naming the depth, likely quota cause, and remediation; the
pre-#1544 stall was silent. The cause-labeled
`ai_memory_federation_push_dlq_quarantined_by_cause_total{cause}`
counter (closed label set
`quota`|`unenrolled_peer`|`unenrolled_author_strict`|`namespace_probe_unresolvable`|`id_drift`|`permanent`|`peer_removed`|`other`)
is the companion. The set has grown twice since #1544 and this
enumeration had drifted behind both: `unenrolled_author_strict`
(#1464/#1801) labels an honored third-party relayed write refused because
the ORIGIN author has no locally-enrolled key, and
`namespace_probe_unresolvable` (#2488) labels a federated deletion refused
because the receiver could not RESOLVE the target row's namespace, so the
scope gate failed closed — the second is operator-actionable at the
RECEIVER's storage rather than the sender's allowlist, and is dormant
until the delete lane gains a DLQ enqueue (#2498). **#2442** deliberately did NOT add a cause label for legacy positional
routing keys. That condition is decided from the SHAPE of `peer_id`
(structured input a peer cannot influence) rather than from a substring of
`last_error`, because `classify_quarantine_cause` is an ORDERED SUBSTRING
matcher and a peer-supplied INTEGER already reaches that string: the
receiver's own `skipped` count is interpolated into the failure reason, so
a peer answering 200 with `{"skipped": 429}` mints a `429` substring that
matches this classifier's first arm AND `reset_throttled_quarantine`'s
`LIKE '%429%'` (#2672). An arm keyed on a token in `last_error` would widen
that laundering surface, and it would override the row's REAL cause (a
legacy-keyed row already failing `http 400` is still `permanent`).
It has its own counter instead:
`ai_memory_federation_push_dlq_legacy_positional_total`, incremented once
per affected row per replay pass. Non-zero after an upgrade means rows
written by a pre-#2442 binary are still present — see
`docs/TROUBLESHOOTING.md` §federation-push-DLQ. It should fall to zero and
stay there. The label set is
enumerated in exactly one place in code
(`push_dlq::classify_quarantine_cause`); treat that as the SSOT and this
list as a mirror. #1544 also narrows the federation RECEIVE quota: the
receive path now charges the per-agent **storage-bytes** ceiling ONLY,
not the daily memory write-count (`AI_MEMORY_MAX_MEMORIES_PER_DAY`) —
replication is not net-new authorship, so corpus-scale federation under
one author no longer 429-stalls into the DLQ (the daily write-count
quota remains the control on the AUTHORING node's write path).
Quarantined rows are never silently dropped; no CLI drain
surface ships at v0.7.0 — the data-layer drain procedure lives in
[`docs/TROUBLESHOOTING.md` §federation-push-DLQ](TROUBLESHOOTING.html).

**Reflection-depth interop.** When peers run different
`max_reflection_depth` settings, the `enforce_local_cap_on_derived`
function refuses incoming reflections that exceed the **local** cap.
The sending peer's cap is irrelevant. Operators with heterogeneous
mesh configs should pin a mesh-wide depth ceiling in their runbook
to avoid surprise refusals.

## mTLS rotation playbook

1. **Generate new server keypair + cert** on the receiving daemon
   (your CA's standard issuance).
2. **Stage the new cert/key alongside the old**:
   `/etc/ai-memory/server.crt.new` + `/etc/ai-memory/server.key.new`.
3. **For each peer**, issue the new SHA-256 fingerprint and stage it
   alongside the old in `peer-fingerprints.allow` (both fingerprints
   present during the rotation window).
4. **Reload peers' allowlist** (each peer's runbook). Until every
   peer's allowlist accepts both fingerprints, do NOT swap the daemon
   cert — half the mesh will reject the new fingerprint.
5. **Restart the daemon** with the new `--tls-cert` / `--tls-key`.
   The first handshake against the new cert proves the rotation
   landed.
6. **Watch peer-side logs** for handshake failures over the next 24h.
7. **Remove the old fingerprint** from every peer's allowlist after
   the soak period. The deprecated keypair material can now be
   destroyed.

The whole sequence is reversible until step 5; after step 5 the only
rollback is to re-deploy the previous cert (which the old
fingerprint allowlist will still accept on the peer side during the
soak window).

## Cert-revocation procedure

The mTLS allowlist is fingerprint-pinned, not CA-trust-anchored —
**revocation is removal from the allowlist file**, not OCSP/CRL.
Operator procedure:

1. **Identify the compromised peer's fingerprint** (your inventory
   plus `openssl x509 -in <peer.crt> -noout -fingerprint -sha256`).
2. **Remove the line** from `/etc/ai-memory/peer-fingerprints.allow`.
   Leave a `# revoked YYYY-MM-DD by <operator>` comment in the file
   for the audit trail.
3. **Force daemon reload** of the allowlist (today this requires a
   daemon restart — there is no allowlist hot-reload surface yet).
4. **Confirm rejection**: from any host using the revoked cert,
   `curl --cert revoked.crt --key revoked.key https://memory.prod/api/v1/health`
   must fail at the TLS layer.
5. **Remove the peer's row from `AI_MEMORY_FED_PEER_ATTESTATION`** in
   the same change. A future re-issuance under a fresh cert requires
   re-adding both the fingerprint AND the attestation row.
6. **Audit the signed_events chain** with
   `ai-memory verify-signed-events-chain` (see
   [`docs/signed-events-v4.md`](signed-events-v4.html)) over the window
   the revoked peer had access. Tamper detection on the chain bounds
   the blast radius.

## Multi-peer scaling guidance

| Mesh size | Quorum default | Sync cadence | Notes |
|---|---|---|---|
| 2-3 peers | W = 2 (majority) | 30s | Default; small CRDT merge load. |
| 4-10 peers | W = ceil((N+1)/2) | 30-60s | Catchup loop dominates network use. |
| 11-50 peers | W = ceil((N+1)/2) | 60-120s | Consider sharding by namespace prefix. |
| 50+ peers | App-level coordinator | 120-300s | At this scale the substrate's
peer-to-peer mesh model is the wrong shape — use a gossip layer or
a proper consensus coordinator and treat each ai-memory daemon as a
leaf. |

Vector-clock storage scales linearly with peer count. The CRDT-lite
merge cost is bounded by row count, not peer count — adding peers
does not asymptotically hurt merge throughput.

**Design scale envelope (derived topology ceiling).** A **500–1000 agent
cluster**, composed modularly in **500-agent blocks**. The **agent**
figure is a derived topology ceiling, not a measured capacity — no agent
population of that size has been run. The **peer** dimension of the table
above IS measured: a real enrolled full mesh at **N = 2, 5, 10, 25 and 50
peers, single-host**, every rung converging a 1,000-memory corpus on every
node, with the fan-out knee between N = 10 and N = 25 and visible
back-pressure (locally-durable `202` responses) at N = 50 — i.e. the
~50-peer row above is where the substrate genuinely stops being the right
shape. The largest **cross-host** measured federation is still **2 nodes**.
Numbers, host, and the single-host caveat:
[`bench/capacity-envelope-2921.md`](bench/capacity-envelope-2921.html)
([#2921](https://github.com/alphaonedev/ai-memory-mcp/issues/2921)). Scale
past one cluster by adding independent clusters, never by growing one mesh
past the ~50-peer ceiling above. `docs/enterprise-deployment.md` §11 states the same
rule from the capacity side ("compose independent modules, never
raise one daemon's caps") and marks its per-tier agent counts
PROVISIONAL — believe that marking.

**Blast radius of a single compromised peer.** Default-deny on both
`allowed_namespaces` and `allowed_sender_agent_ids` keeps a compromised
peer from **authoring as other agents** and from **pulling unrelated
namespaces**. Those verbs are contained, and since #2489/#2480 so are the
link, signal and pull-accept lanes (enrolled posture). What remains
uncontained: the peer can read the plaintext of everything replicated
to it. Federation content is not end-to-end encrypted today (mTLS transport only); the end-to-end content encryption status is stated only in the [certification scope statement](compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262).
See also §"At-rest encryption and federation" below.

**Quarantine of provenance-less inbound content, forced ON by the federating
shapes
([#1948](https://github.com/alphaonedev/ai-memory-mcp/issues/1948),
[#2967](https://github.com/alphaonedev/ai-memory-mcp/issues/2967)).**
`AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` is pinned ON by the `[deployment]
shape` on `federated`, `hive` and `production` when unset. On `federated` and
`hive` a non-truthy value is a floor violation and refuses boot; on
`production` the always-engaged `asi-hard` posture refuses a non-truthy value
the same way, so no hardened shape can run with it off. It stays `false`
(permissive, listed by `ai-memory config show`) only on `singleton` and
`team` unless `asi-hard` is selected there too. One truthiness grammar
(`1`, `true`, `yes`, `on`, case-insensitive after trim) is shared by the
shape floor, the `asi-hard` floor and the `/sync/push` receive reader. Route-IN
quarantines any inbound relayed memory that did NOT reach
`attest_level=agent_attested` (no verified per-write content signature —
it would otherwise land `claimed`): the row is stored with the system-only
`lifecycle_state=quarantined` and is structurally hidden from **every**
read/egress lane on this node, but the bytes still CRDT-converge (only the
local view differs). **Honest caveat: a quarantined row does NOT relay
onward — it is hidden AND black-holed until dequarantine** (either
automatically when a re-received copy later verifies `agent_attested`, or
by operator dequarantine). Each quarantine increments
`ai_memory_fed_quarantined_unattributed_total` and emits one WARN; the
counter is always zero when the knob is off (the singleton and team shapes unless set; the federated, hive and production shapes force it on), so a non-zero
value means a peer is relaying provenance-less content this node is
black-holing.

**Delivered boundary vs documented boundary.** The boundary this
substrate delivers today is **separately-administered peers inside one
organisation**. It is *not* a boundary between mutually distrusting
tenants: `trust_domain` is a credential-replay scope only (it rejects a
credential minted for another fleet and enforces nothing between
tenants *inside* one domain — it is consulted only under
`src/federation/identity/`, never on the receive path), and the stated
in-domain confinement primitive is `PeerScope.allowed_namespaces`,
**which every inbound write lane now consults under an enrolled
posture (#2489/#2480)**. The residual reason this is not a
mutually-distrusting-tenant boundary is that federation replicates
plaintext (see the [certification scope statement](compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262)) and `trust_domain` is credential-replay scope only.
For heterogeneous trust,
§8.8 of `docs/enterprise-deployment.md` gives the correct answer:
**use multiple disjoint swarms**, not one mesh with scopes.

## Per-peer freshness (#3654)

Before #3654 a catch-up failure (a non-2xx answer or an unreachable peer)
was logged at DEBUG and no series said which peer had stopped
converging, so a quiet peer, a partitioned one, a dead worker and a peer
that silently rejects our pushes all looked the same. The registry in
`src/federation/freshness.rs` now records, per configured peer and per
direction (`pull` = our catch-up of the peer, `push` = our writes to it),
the last attempt, the last success, the failure streak and the class of
the last failure, plus the peer's clock offset and its push-DLQ backlog.
The series are listed in `docs/API_REFERENCE.md`.

Every timestamp comes from this node's clock at the moment it observed
the outcome; a peer's own clock is measured (`clock_skew_seconds`) but
never used as a freshness value, so a skewed peer cannot look fresh. A
series appears only after its first observation: a peer we have never
pushed to has no push timestamp at all, not a `0`.

| Symptom | What the series show |
|---|---|
| Quiet (UNKNOWN, not healthy) | No recent attempt in either direction. Silence carries no liveness signal: a push happens only when there is something to push, so an old `last_success{direction="push"}` says nothing about whether the peer would accept the next write. The pull direction is the only periodic liveness probe, and where no catch-up loop runs there is none (the cadence series is then absent and `reachability` in `/api/v1/monitoring/status` is `unknown`). |
| Responding | Pull attempts and successes advance every catch-up interval, and every push attempt succeeds. |
| Stopped accepting our pushes | `last_attempt{direction="push"}` newer than `last_success{direction="push"}`; `consecutive_failures{direction="push"}` climbing; the class says why (`unauthorized`, `server_error`, `not_applied`, ...). |
| Unreachable or partitioned | The same shape on `pull`, class `unreachable`. |
| Catch-up worker stalled | `last_attempt{direction="pull"}` stops advancing; alert when `time() - last_attempt` exceeds a few multiples of `ai_memory_federation_catchup_interval_seconds`. |

Logging stays quiet for transients and speaks up for sustained failure: a
single failed attempt is still a DEBUG line, the third consecutive
failure in one direction logs a WARN under the
`federation.peer_freshness` target, and the WARN repeats only when the
streak doubles (3, 6, 12, 24, ...), so a peer that is down for a day
costs a dozen lines. The first success after an escalated streak logs
one INFO naming how long the peer was failing. A fan-out task that
panics is now attributed to its peer instead of being reported as an
anonymous join error.

A panicked or cancelled fan-out task counts toward that peer's push
streak on purpose (the write it carried did not reach the peer), and the
WARN says the cause was local (`task_failed`, "a panicked or cancelled
fan-out task on this node, not a peer response").

`ai_memory_federation_catchup_interval_seconds` exists only while a
catch-up loop runs; a node with no catch-up loop exports no cadence at
all, never a `0` that would read as a zero-second interval and silently
disarm the stall alert. Clock skew is measured from the `Date` header of
catch-up (pull) responses only, so a push-only node reports none.

The same data backs the per-peer block of `/api/v1/monitoring/status`
(#3646): `reachability` (pull-derived; `unknown` with a reason when no
catch-up loop runs, no pull was observed, or the last pull is older than
three catch-up intervals), `last_successful_push_age_seconds` and
`last_accepted_push_at_seconds` (the last push the peer applied),
`last_push_attempt_at_seconds`, `dlq_depth`, `dlq_oldest_age_seconds`
and `clock_skew_seconds`. An observed field renders
`{"state": "available", "value": ...}` and a field this node has not
observed renders `{"state": "unavailable", "reason": ...}`, never a bare
number.

Deliberately not covered by #3654: per-peer replication lag and catch-up
progress are NOT measured (the two status fields stay `unavailable`,
tracked in #3681), and the `ai-memory sync-daemon` lane
(`sync_cycle_once`) records no freshness at all (tracked in #3682); only
the `serve` fan-out and catch-up lanes are observed.

The `peer` label is the minted `peer-h1…` id, the same key the push DLQ
and the boot `registered peer` log line use. An id of any other shape is
hashed before it can reach a label or a log field, because older and
test configurations have used the peer URL itself as the id and a URL
can carry credentials.

## Troubleshooting

| Symptom | Likely cause | Diagnostic recipe |
|---|---|---|
| Inbound `/sync/push` returns 403 `peer_id_header_missing` | Peer's HTTP client isn't setting `x-peer-id` | Fix the peer's outbound config; the header is mandatory under default-deny. |
| Inbound `/sync/push` returns 403 `sender_agent_id_mismatch` | Body's `sender_agent_id` is not in the peer's allowlist | Either remove the field (peer authors as itself) OR add the claimed value to `allowed_sender_agent_ids` for this peer-id in the JSON. |
| Outbound `/sync/since` returns empty payload | No matching `allowed_namespaces` entry for the requesting peer | Add a glob pattern that matches the namespace the peer is trying to pull. Verify with `namespace_allowed_test_glob`. |
| TLS handshake fails | Peer cert not in `peer-fingerprints.allow` | Recompute the SHA-256 fingerprint and add it (or fix the typo). |
| `AI_MEMORY_FED_PEER_ATTESTATION` parse warning at startup | JSON syntax error in the env var | `echo $AI_MEMORY_FED_PEER_ATTESTATION | jq .` — fix the syntax. Substrate is running in default-deny until you do. |
| Reflections refused with `reflection depth N would exceed local cap M` | Sending peer's depth exceeds local namespace cap | Verify with the `enforce_local_cap_on_derived` tests. Either bump the local cap or raise the issue with the sending peer's operator. |
| Quorum write hangs | One peer is unreachable; W > available peers | Inspect `tests/federation_b2_hardening.rs` for the timeout shape. Drop the unreachable peer from `FederationConfig` until the outage is resolved. |

## Operator runbook (3am procedures)

**Suspected compromised peer cert.** Follow the cert-revocation
procedure above. Total time-to-revoke from operator confirmation:
~2 minutes (allowlist edit + daemon restart). Audit the
`signed_events` chain afterwards — V-4 detects tamper but does not
remediate; the operator decides whether to roll back affected rows.

**Mesh-wide write failure after env change.** Most likely cause is
`AI_MEMORY_FED_PEER_ATTESTATION` JSON breakage. Look for the
`failed to parse peer-attestation env var as JSON` warning. The
daemon does not refuse to boot on parse failure — it runs in
default-deny, so writes don't error out, they get refused. Restore
the previous env var value, restart, validate with `jq` before
re-rolling.

**One peer's writes are landing under the wrong `agent_id`.** Check
whether `AI_MEMORY_FED_TRUST_BODY_AGENT_ID=1` is set. Default
behavior re-stamps inbound rows with the peer's identity; the bypass
trusts the body's claim. If the env is set unintentionally, unset
it and restart — but expect peer pushes to start failing if the
peers are claiming non-self identities and don't have allowlist rows.

**Hardening sanity check.** Run the federation hardening test suite
locally against a fresh build before any production cert/env
rotation: `AI_MEMORY_NO_CONFIG=1 cargo test --test federation_b2_hardening`
+ `cargo test --test g_issue_238_sender_attestation` +
`cargo test --test g_issue_239_sync_scope`. All green = the
production daemon will refuse the same attack shapes.

## Hardening lineage

- The v0.6.x default was "any TCP peer can push if they speak the
  protocol". The v0.7.0 default is "authenticated peer cert AND
  operator-allowed peer-id AND in-scope namespace OR refusal". Three
  concurrent layers, all enforced.
- The original Ed25519 `signature` column shipped in v0.6.3 was a
  dead column — v0.7.0 fills it via the Ed25519 attestation
  track (H1-H6). Inbound federation re-verifies link signatures via
  `POST /api/v1/links/verify`; see
  [`docs/signed-events-v4.md`](signed-events-v4.html) for the V-4
  audit chain that records each verification outcome.
- The peer attestation work (#238) added body-vs-header claim
  cross-checking. The scope-filter work (#239) added per-peer
  namespace allowlists. Both default-deny; both pinned by their own
  test binaries.

See also: the **zero-touch CA-rooted trust** companion at
[`docs/federation-identity.md`](federation-identity.html) (the O(1)
credential system layered on top of this hardening),
[`docs/MIGRATION_v0.7.md` §"Federation hardening"](MIGRATION_v0.7.html#federation-hardening),
the canonical inventory in
[`docs/internal/v070-feature-inventory.md` §"Feature: Federation hardening"](internal/v070-feature-inventory.html),
the V-4 audit chain that records peer-write events at
[`docs/signed-events-v4.md`](signed-events-v4.html), the governance
pipeline that consumes federated rule writes at
[`docs/governance.md`](governance.html), the hook pipeline that fires
on every inbound peer write at
[`docs/hook-pipeline.md`](hook-pipeline.html), the K8 quotas substrate
that gates inbound peer writes per claimed agent_id at
[`docs/k8-quotas.md`](k8-quotas.html), the K10 SSE approvals path that
streams federated approval requests at
[`docs/k10-sse-approvals.md`](k10-sse-approvals.html), and the sidechain
transcripts whose decompression cap protects against peer zstd-bomb
DOS at [`docs/sidechain-transcripts.md`](sidechain-transcripts.html).
