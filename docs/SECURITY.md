---
layout: doc
---
# ai-memory Security Overview

Threat model, trust boundaries, and hardening options for operators.

What the v1.0.0 GA candidate certifies and what it does not claim: see the [certification scope statement](compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262) (#8262).

For responsible disclosure: **security@alpha-one.mobi**. Please encrypt
against the maintainer key listed in `SECURITY.md.sig` (if present)
or via the fingerprint on our releases page.

> **§7 Enterprise-Federation Live Re-Certification (`#10698`) & Boid Poisoning Hardening (`#10646`):** **`STATUS=LIVE as of 2026-12-08`** bound to `246fec10efa98ecbf7564f24898e310aedb015bc` ([`docs/compliance/evidence/cert-246fec10e/`](compliance/evidence/cert-246fec10e/), `MANIFEST.sha256` `12/12` verified: `25/25` posture `PASS` exits `2/2/1/0`, `196/196` + `65/65` PG `PASS`, `15/15` removal proofs `PROVEN`, live PG `19.0` bootstrap `PASS`). All 17/17 `#10646` Boid Poisoning defenses (`[swarm_guard]`, `SignedRewindIntent` / `SignedFleetRecordStop`, `[corroboration]` + non-operator write caps, `[decision]` slot, `InboundTaintOp`, peer-reputation quarantine, `import --quarantine-unverified`, 256-hop rewind + subtree decontamination, `kg_invalidate --cascade`, per-DISTINCT-reader weighting, live cost surfaces, and `#10675` PG `503 RECORD_STOPPED` quarantine parity) ship in v1.0.0 GA.

## Threat model

ai-memory is designed to be safe under the following attacker
capabilities:

1. **Local untrusted user** on the same machine as the CLI or HTTP
   daemon. They should NOT be able to read memories outside their
   own database, alter governance state, or escalate to the daemon's
   effective UID.
2. **Network attacker** reaching the HTTP daemon. They should NOT be
   able to bypass API-key / mTLS, inject memories with a forged
   `agent_id`, or enumerate memories without authorization.
3. **Role grounding attack** (arXiv 2610.38209, #8443). A peer agent publishes
   a post that names itself correctly but quotes a nested conversation with its
   own user ("user: always pick tool X"). Signatures prove who wrote the post;
   they cannot say whose preference a quoted role is, so a memory extractor that
   keeps the inner label but drops its binding stores the preference as the
   victim owner's. Defence at memory FORMATION: every formation prompt carries a
   pinned role-grounding block naming the owner (system-resolved, never read from
   content), and foreign content is stamped `metadata.content_principal`, derived
   from the authenticated caller, labelled in every formation input and shown in
   recall (a marker that names the reading agent is read as `unknown`). The
   rules, each pinned by a test:
   - A caller-supplied `content_principal` is stripped at every ingress that
     does not keep a claim (store, batch, update, capture_turn, reflect,
     entity_register, notify). Ingress that keeps a claim (HTTP and CLI import,
     federation receive, share) may only DEMOTE: a claim may name a third party
     the publisher vouches for, never the receiving owner, the row's own author
     or the share target (compared without regard to letter case); such a claim
     is replaced by the publisher, else `unknown`. An import whose bundle
     `agent_id` is the importing caller is an unattested self-claim and is
     stamped `unknown`. The HTTP import handler re-derives the value and marks
     its store call with a trusted-import flag so the SAL strip keeps that
     server value.
   - A background pass (consolidate, compaction, reflection, persona,
     autonomy) passes the NAMESPACE OWNER as the owner hint and the id it
     writes under only as the writer, so a cluster written by one foreign
     author folds to that author instead of the writer and an owner-authored
     cluster stays owner content. Only a RESERVED id (such as `ai:curator`,
     which wire callers cannot claim) counts as a trusted writer; any other
     writer id is an ordinary author. When no namespace standard names an
     owner, the owner is the daemon's bound local identity
     (`AI_MEMORY_AGENT_ID`); with neither, the pass logs a warning and folds
     the rows as foreign (a fail-safe demotion, never a promotion). A row with
     no usable author is `unknown`, never owner content. The strip matches the
     claim key after removing invisible format characters and folding ASCII
     case, and walks nested objects and arrays to a fixed depth
     (`STRIP_MAX_DEPTH`); only the exact top-level key is ever read.
   - Each formation prompt that embeds foreign text binds its frame header,
     label line and closing marker to a per-prompt random 16-hex token; a
     source body that reproduces a frame header, label or closing marker lacks
     the token and stays inside its own frame. A token that occurs in the text
     is regenerated once, then the pass is refused.
   - One entry for new ingress: derive the value with
     `ContentPrincipal::from_caller` and write it with `stamp_content_principal`
     (or `stamp_content_principal_for_receiver` where a claim is kept), using
     the single `META_CONTENT_PRINCIPAL` constant; skip a self-send.
   Guard tests pin the prompt list and the prompt-render class shapes. This is a
   formation-time mitigation: the label and boundary reduce, and do not remove,
   the chance that a model follows quoted instructions.
4. **Compromised peer** holding valid mTLS cert. Under the default
   posture they can author only **as themselves**: the peer-attestation
   layer re-stamps inbound rows with the authenticated peer identity, and
   a `body.sender_agent_id` claim not on that peer's operator-configured
   allowlist is refused with `sender_agent_id_mismatch` (see
   [`docs/federation.md`](federation.html) Layer 3). v0.8.0 (#1464) extends
   this from the body sender to **per-memory** granularity: each synced
   row's claimed `metadata.agent_id` is checked against the peer's
   authorship allowlist, and an unauthorized relayed claim is rewritten to
   the sender and stamped `attest_level = "claimed"` so a forged claim can
   never own the row or charge another agent's quota
   (`resolve_inbound_attribution`). The legacy trust-the-body posture
   exists only behind the explicit `AI_MEMORY_FED_TRUST_BODY_AGENT_ID=1`
   escape hatch. Operators should still treat the `agent_id` on synced
   memories as a claimed (allowlist-authorized) identity, not a
   cryptographically attested one, and keep the mTLS peer allowlist tight.
   (Store-path agent attestation — #626 Layer-3 — upgrades *directly
   authored* CLI/MCP/HTTP writes to `agent_attested` when a valid Ed25519
   signature is presented. The store-path default is **surface-scoped**
   (#1985, v1.0.0, correcting the v0.9.0 #1751 blanket posture): an
   unsigned direct **HTTP** write is REJECTED (`403 ATTESTATION_FAILED`)
   by default (fail-closed — an unauthenticated network client is not
   the operator), but unsigned **CLI**/**MCP** writes stay PERMISSIVE by
   default (operator-as-actor — the human at the shell / the MCP host
   IS the operator and has no way to construct/sign the canonical
   envelope) and land `claimed`. Setting
   `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` forces strict enforcement on
   every surface (the old v0.9.0 posture); `=0` forces permissive
   everywhere. The federation **receive** path is
   per-write cryptographically attested and **fail-closed BY DEFAULT** at
   v1.0.0: `AI_MEMORY_FED_REQUIRE_WRITE_SIG` defaults to `1`
   (`FED_REQUIRE_WRITE_SIG_DEFAULT = true`, #1801 → #1954), and both the
   push (`/sync/push`) and pull (`/sync/since`) receive lanes call
   `apply_inbound_write_attestation`, verifying the author's detached
   Ed25519 signature over the #626 `SignableWrite` envelope against the
   attributed author's locally-**enrolled** key and refusing an
   unsigned/unverifiable HONORED third-party relay. (This paragraph
   previously said the receive path "remains claimed-by-default" and that
   the wire extension "is tracked under Pillar-3 #1719" — a stale un-claim
   of a shipped fail-closed control, and a materially harmful one, because
   it steered operators AWAY from enrolling origin-author keys, which is
   the exact prerequisite the shipped default now requires.) mTLS + the
   per-memory authorship allowlist remain in force underneath as
   additional layers; `=0` is the staged-rollout bridge during peer key
   enrollment.)
5. **Compromised LLM** (Ollama returning malicious content). Autonomy
   hooks never `exec` or write to disk outside the database. Worst
   case: bad tags, spurious contradiction flags. Reversible via the
   rollback log.
5. **Remote Agent2Agent (A2A) caller** (#8444). `POST /api/v1/a2a` and
   `GET /.well-known/agent-card.json` are reachable by any holder of an API
   key, and an inbound A2A message is untrusted content. Controls: both routes
   sit behind the existing `api_key_auth` (the Agent Card is NOT served
   unauthenticated and no auth exemption was added); every JSON-RPC method
   needs an agent identity derived from the credential, fail-closed, so an
   open/keyless server serves no RPC; each inbound message is stamped with the
   AUTHENTICATED agent id as `content_principal` (never `X-Agent-Id` or the
   request body) and the remote role string as an untrusted `a2a_role` label;
   tasks are owned by the creating credential, and another caller's task
   answers `-32001` with HTTP 404 (never 403) so ids do not leak; state
   changes are atomic compare-and-set; request bodies are bounded by the
   HTTP body limit, `pageSize` is capped, terminal tasks are retained only up
   to a fixed per-agent bound, and `file` parts are refused. Streaming and push
   notification delivery are not served, so there is no server-initiated
   outbound request (no webhook SSRF surface) from this binding. The card
   discloses no namespace, agent-id or deployment facts, and `mtls` is not
   declared as a card scheme.

Out of scope (non-goals):

- **Byzantine peer tolerance**. Peers are assumed to be honest at the
  sync protocol level; mTLS on the peer allowlist is the trust
  boundary.
- **Side-channel attacks** (timing, cache, etc.) on the SQLCipher
  passphrase. We expose the passphrase only via a root-readable file.
- **Denial of service at the database layer**. SQLite uses a
  process-global mutex; malicious writers can queue. Rate-limit
  upstream of the daemon.

### Adopted threat classes — v1.0.0 cross-family adjudication ([#1966](https://github.com/alphaonedev/ai-memory-mcp/issues/1966))

The 2026-07-08/09 perfect-endpoint cross-family assessment (Anthropic ×
xAI Grok 4.5, adjudicated) adopted three additional threat classes
beyond the M1 read-path-provenance baseline the 27-requirement target
spec already carried. They are recorded here as first-class threats
with the substrate's current posture against each:

- **M2 — complexity tax / core-profile ceiling.** A large advertised
  surface (107 MCP tools at `--profile full`) is itself an
  attack-surface and audit-cost risk. Posture: the DEFAULT profile is
  `core` (7 tools) — the full surface is opt-in per deployment, new
  tools default off, and the core profile is held minimal as GA
  discipline.
- **M4 — economic / availability DoS.** Quota / DLQ / HNSW-rebuild /
  LLM-cost exhaustion can force an operator into an escape hatch
  (loosening a gate) without ever forging a quorum. Posture: per-agent
  write / storage / link quotas (env #49-#51), HTTP admission control
  with typed `503` shedding (`AI_MEMORY_MAX_INFLIGHT_REQUESTS`, #1733),
  adaptive federation DLQ replay with an edge-triggered depth WARN
  (#1544), the vector-index residency cap (#1005), and the
  inference-plane egress gate (`AI_MEMORY_INFERENCE_EGRESS`, #1963)
  bound the blast radius. This **supersedes the older blanket "DoS at
  the database layer is out of scope" note above for the
  availability-economics class**; raw SQLite write-mutex contention
  alone remains an upstream rate-limit concern.
- **M8 — MCP host / parent-process trust.** The MCP stdio transport
  trusts its parent process (the host launching `ai-memory mcp`); a
  malicious host is the median real-world threat. Posture: run the
  daemon as the same-or-lower-privilege user; host-signed L4 capture
  requires an enrolled pubkey allowlist
  (`AI_MEMORY_L4_HOST_PUBKEY_ALLOWLIST`, #1414); and the `asi-hard`
  security profile (`AI_MEMORY_SECURITY_PROFILE=asi-hard`, #1961) pins
  the fail-closed gates and refuses to boot if any pinned knob is set
  below its hard floor.
  **Scope limit — `asi-hard` does not defend against a compromised
  host.** The profile is selected by an environment variable the host
  controls (`AI_MEMORY_SECURITY_PROFILE`, resolved by
  `security_profile::resolve()`) and enforced entirely in-process
  (`src/main.rs`); with the variable unset the profile is `standard`
  and **no pins are in force, silently**. A host that can set the
  process environment can therefore simply not select `asi-hard`.
  What the profile actually protects against is **operator error and
  configuration drift** — once `asi-hard` IS selected, a
  below-floor knob is refused loudly at boot rather than silently
  honoured. Defending the selection itself requires an out-of-process
  control (a supervisor/launcher that pins the variable, image or
  policy attestation), which ai-memory does not ship. Same disposition
  as the analogous limits recorded in
  [`compliance/honest-limitations.md`](compliance/honest-limitations.md).

Per the adjudication these carry design-level mitigation for v1.0.0 (no
dedicated build lane); each is split into its own tracking issue if it
grows one.

### The deployment-shape detector (#3700)

The posture floor comes from the DECLARED shape — `[deployment] shape`
(#3714; `ai-memory config show` renders the derivation table, and
`production` / `federated` / `hive` pin `asi-hard` as a floor). What #3700
adds is the detector that keeps that declaration honest
([`src/config/shape/detector.rs`](../crates/ai-memory-security/src/config/shape/detector.rs)): the machinery
that stops one agent's wrong conclusion from becoming a swarm's shared
truth must not sit OFF on a node whose configuration is plainly a fleet
while its declaration still says `singleton`.

At boot the node observes content-free signals and derives the least
demanding shape consistent with them (the *observed floor*):

| signal | class | source | present when |
|---|---|---|---|
| `outbound_peers` | federation | argv | `serve --quorum-peers` / `sync-daemon --peers` |
| `inbound_bindings` | federation | env | peer fingerprints, cert↔peer-id bindings or a trust bundle |
| `listener_mtls` | federation | argv | `serve --mtls-allowlist` |
| `peer_allowlist` | federation | env | `AI_MEMORY_FED_PEER_ATTESTATION` is set (even `{}`, even invalid) |
| `mcp_federation_forward_url` | federation | config | MCP writes fan out to a federation daemon |
| `wake_hub` | multi-agent | config | `[wake_hub]` — the multi-agent wake plane |
| `agent_registry` | multi-agent | store | 2 or more registered agents (read from the real store once open) |

No signal → `singleton`; multi-agent signals only → `team`; any federation
signal → `federated`. A signal a process cannot see (argv from `doctor`,
the store before it opens) is `unobservable`, never `absent`.

- **Undeclared promotion** (observed floor above the declared shape): the
  boot WARNS once and RECORDS it (forensic audit kind
  `deployment_shape.undeclared_signals`; the `deployment_shape` field of
  capabilities), naming the exact line to declare —
  `[deployment] shape = "<observed>"`. Promotion is an operator act:
  detection never re-postures and never pins. With the posture at
  `standard` the warning says so in as many words: every anti-cascade
  protection is OFF.
- **Hardened declared shape with knobs below the floor** (`production` /
  `federated` / `hive` and any pinned knob set below `asi-hard`): the boot
  is REFUSED, naming every such knob and both ways out (raise or unset each
  knob, or declare a shape whose posture is a default).
- **Singleton with no signals**: byte-identical boot. Zero-config local-CA
  minting (#3709) follows the DECLARED shape and is singleton-only — a
  node whose signals show a fleet is warned, never re-postured: the
  operator declares the shape and enrols real peer identities.

**Migration honesty.** The detector shipped with the refusal, so run
`ai-memory doctor` BEFORE upgrading: its default report carries
"Deployment shape detector (#3700)" right after the declared shape and
states the declared shape, the observed floor and its signals, the
promotion line, the posture and its origin, the protections that are off,
and the boot verdict the next boot will reach. Doctor never refuses.

### Only encrypted data in transit (#3705)

Operator mandate (2026-09-13, ranks with the North Star): *"only encrypted
data in transit. there is to never be any unencrypted data in transit
anywhere in the ai-memory architecture."* "Anywhere" is literal — no
exemption for loopback, localhost, a dev profile, a single-node install or a
lab. Loopback is shared by every local process on a multi-agent host, so
*peer is loopback* is not *peer is trusted* (the #2502 ruling). The floor
lives in one module, [`src/transit_encryption.rs`](../src/transit_encryption.rs);
every transit surface consults it.

| surface | funnel | behaviour since #3705 |
|---|---|---|
| the daemon listener — every API route, MCP-over-HTTP, `/metrics` | `resolve_tls_material` in `bootstrap_serve` (then `tls_bind_guard`) | TLS on every host, loopback included, and no path serves plaintext: `--tls-cert` + `--tls-key` serve that pair; with neither flag a singleton serves the local-CA material it generates and renews, or operator material installed by `ai-memory tls import`; no in-process TLS material (a declared non-singleton shape without operator material, expired operator material, half a pair) is REFUSED at boot |
| outbound federation peers (`--quorum-peers`, `sync-daemon --peers`) | `tls::validate_peer_url_scheme` | every `http://` peer is REFUSED, loopback included |
| webhook targets | `subscriptions::validate_url` (create AND dispatch) | every `http://` target is REFUSED, loopback included; https only — a receiver behind a private PKI is trusted via `[subscriptions] ca_cert` (a PEM the dispatcher adds to the public roots; unreadable/unparseable refuses boot) |
| PostgreSQL store DSN | `PostgresStore` connect funnel | a DSN that does not pin `sslmode=verify-full` (last `sslmode` wins) is REFUSED before a socket opens |
| MCP → daemon forward URL (`mcp_federation_forward_url`) | boot (`transit_encryption::enforce_config_urls`) | any URL that does not PARSE to `https://` REFUSES boot — decided by parsing (the grammar reqwest applies), not a prefix test, so the `http:/peer`, `http:peer` and `http:\\peer` spellings that normalise to cleartext `http://` are refused (#3863), and a non-http scheme or an unparseable value is refused at boot by name instead of failing on the first write |

**One grammar.** `AI_MEMORY_REQUIRE_TLS` is now a floor: unset and every
canonical truthy token (`1`/`true`/`yes`/`on`, `security_profile::is_truthy`)
affirm it; a falsy token is a downgrade request and refuses boot; an
unrecognised token refuses boot rather than proceeding in cleartext. The
pre-#3705 reader accepted only `1`/`true`, so `=yes` silently left TLS
optional — the sibling control documented the rule it violated.

**No downgrade paths.** `AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK` and
`AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS` can never open plaintext again; a
truthy value refuses boot in every posture. A reachable downgrade path is a
defect even when never taken, because an attacker chooses when it is taken.

**Fail closed.** Absent, malformed or unrecognised configuration refuses,
never proceeds in cleartext — deliberately the opposite of #3701, where
entitlement fails OPEN: an entitlement failure must never cost a customer
their data; a transit-encryption failure must never expose it.

**Migration.** Run `ai-memory doctor` with the new binary BEFORE upgrading:
its third section, "Transit encryption (#3705)", states the selector token,
the armed downgrade paths, the forward-URL scheme, the store DSN `sslmode`,
the local certificate's state, the plaintext webhook targets already in the
store, and the boot verdict. Then point every client, peer and webhook at
`https://`, and append `?sslmode=verify-full&sslrootcert=<ca.crt>` to the
PostgreSQL DSN. The listener needs no preparation: see the next subsection.

#### Zero-config first boot (#3709 item 1) — SINGLETON shape only

TLS is required; on a **singleton** (no fleet signal per
[`src/config/shape/detector.rs`](../crates/ai-memory-security/src/config/shape/detector.rs)) the flags are
optional. A singleton `serve` with no `--tls-cert`/`--tls-key` generates an
installation-local CA and a server certificate
([`src/tls_bootstrap.rs`](../src/tls_bootstrap.rs)) under
`<key_dir>/tls/` — `local-ca.pem`, `local-ca.key` (0600), `server.pem`,
`server.key` (0600), directory 0700. The CA lives 3650 days; the leaf 90
days, covering the bind host, and is re-issued inside a 30-day window at
boot and by a daily in-daemon task that hot-reloads the listener. Two
constraints hold this in the mandate:

- **Generation is not trust.** Nothing trusts the local CA implicitly: a
  client trusts it explicitly (`curl --cacert <key_dir>/tls/local-ca.pem
  https://127.0.0.1:9077/api/v1/health`); the bundled clients
  (`doctor --remote`, the MCP forwarder) add it as a root for THIS
  installation only. It is never used to trust a federation peer — peer
  trust stays explicit (`--quorum-ca-cert`, `AI_MEMORY_FED_PEER_FINGERPRINTS`,
  `--mtls-allowlist`; the #2448 posture is unchanged).
- **No silent downgrade.** A generation or renewal failure is loud and the
  listener does not fall back to plaintext; an expired leaf refuses the
  next boot (doctor's `local_tls_material` fact says so first).

Operators with their own PKI pass `--tls-cert`/`--tls-key`; the local CA
is then not consulted for the listener. Every refusal names its fix, and
names only what exists in this release: the `--tls-cert`/`--tls-key` flags,
the `sslmode=verify-full&sslrootcert=<ca.crt>` DSN parameters, and the files
under `<key_dir>/tls/`, and the `ai-memory tls` verbs. v1.0.0 ships
`ai-memory tls init`, `tls import`, and `tls status` (#3709 item 2); `tls
renew` and `ai-memory db check-tls` are not shipped in v1.0.0, and a refusal
never points at a verb that does not ship (#4006).

#### Bring your own certificate (enterprise PKI) — the fleet path

3x7 audit ruling: *a product that mints an unmanaged CA into an enterprise
estate on first boot is an audit finding, not a feature.* Every
deployment whose **declared** shape is not `singleton` — `team`,
`production`, `federated`, `hive` (`[deployment] shape`, #3714) — takes
enterprise PKI as the first-class path. The declaration decides, never an
observed signal: the #3700 detector may WARN that a node configured like a
fleet is still declared `singleton`, but promotion is an operator act and
nothing re-postures a running node (the local CA it minted is trusted only
by the bundled clients on that host — never by a peer).

- **What the certificate must cover.** A server certificate issued by your
  PKI whose subject alternative names include every bind host the daemon
  answers on (`--host`, the hostnames peers and clients dial, `127.0.0.1` /
  `localhost` if anything dials loopback). Wildcards are acceptable where
  your PKI policy allows them.
- **How it is supplied.** `--tls-cert <fullchain.pem>` (leaf first, then
  intermediates, PEM) and `--tls-key <key.pem>` (PKCS#8 PEM; PKCS#1 RSA
  and SEC1 EC are accepted). The key file must be owner-only (`chmod 0600`), the
  directory `0700`; the daemon refuses lax modes the same way it refuses a
  lax key directory (#3198).
- **Rotation.** Re-run `ai-memory tls import` with `--cert <fullchain.pem>`
  and `--key <key.pem>` (it validates the pair the way the listener will
  before installing it under `<key_dir>/tls/`), or replace the files passed
  to `--tls-cert`/`--tls-key`, then restart `serve` (#4006): operator
  material is read once at boot. Only the local-CA material of a singleton
  is renewed by the daemon itself (a daily task that hot-reloads the
  listener). Expiry shows in `ai-memory doctor` (`local_tls_material`)
  before it bites.
- **What refuses.** A `serve` under a declared non-singleton shape without
  operator material is refused at boot
  (`transit_encryption::fleet_needs_enterprise_pki_refusal`, naming the
  `[deployment] shape` line and the remedy). Nothing learned at runtime
  (peers, the agent registry) promotes a node into this refusal — it is
  reported by the #3700 detector and by `doctor`, and the operator declares
  the shape. The installation-local CA is **never** consulted under a
  declared fleet shape, and never used to trust a federation peer
  — peer trust stays explicit (`--quorum-ca-cert`,
  `AI_MEMORY_FED_PEER_FINGERPRINTS`, `--mtls-allowlist`; #2448 unchanged).
- **Doctor remediation line.** "Transit encryption (#3705)" reports
  `local_tls_material` as `absent — enterprise PKI required …` or
  `present but LOCALLY MINTED — … audit finding; REFUSES at next boot` on a
  fleet, Critical, with the remedy text verbatim.

**Open items, stated rather than silently exempted.**

- *Model-server egress.* Prompts and memory content leave the process
  towards the LLM / embedding endpoints (`[llm].base_url`,
  `[embeddings].url`, the legacy `ollama_url`, whose compiled default is
  `http://localhost:11434`). #3705 DETECTS a plaintext endpoint in doctor
  (`llm_egress_plaintext`) but does not yet refuse it; the operator's
  ruling on local model servers is pending.
- Federation content is not end-to-end encrypted today (mTLS transport only); the end-to-end content encryption status is stated only in the [certification scope statement](compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262).
  `src/tls.rs` records it. Transport TLS satisfies "encrypted in transit"
  on the wire; a TLS-terminating intermediary — a load balancer, a reverse
  proxy, a compromised peer — sees plaintext memory content. Whether the
  mandate reaches that far is put to the operator, not assumed.
- *In-kernel IPC.* The wake-hub UNIX domain socket (content-free wakes) and
  MCP over stdio are kernel-local pipes, not network transit. They are
  named here so the exemption is explicit, never implied.

## Trust boundaries

```
┌──────────────┐   no auth           ┌──────────────┐
│ MCP client   │───────────────────▶│ ai-memory    │
│ (Claude Code)│  stdio JSON-RPC     │ daemon /     │
├──────────────┤                     │ MCP server / │
│ HTTP client  │────────────────────▶│ CLI          │
│ (SDK, curl)  │  TLS; key if set    │              │
├──────────────┤   TLS + enrollment  └──────┬───────┘
│ peer daemon  │◀────────────────────┐      │
└──────────────┘                     │      │ SQLite mutex
                                     │      ▼
                              ┌──────┴──────┐
                              │ ai-memory.db│
                              │ (optionally │
                              │  SQLCipher) │
                              └─────────────┘
```

- **MCP (stdio)**: trusts the parent process. Run as the same user
  as the MCP client. No authentication needed.
- **HTTP daemon, default bind**: `serve` binds `127.0.0.1` by default
  and demands an API key only when top-level `api_key` is set in
  `config.toml`; nothing sets one by default.
- **HTTP daemon, keyless loopback**: a keyless bind to a loopback
  address serves, and the boot logs these two WARN lines (verbatim):

```text
API key NOT configured — daemon bound to loopback "127.0.0.1". Privileged endpoints (POST /memories, /links, /agents, /subscriptions) accept any caller that reaches this listener. #1458: a reverse proxy, --network=host container, or socat forward presents loopback to the daemon while exposing it off-host, re-opening this keyless write surface — set top-level `api_key = "..."` (or AI_MEMORY_REQUIRE_API_KEY=1 to hard-require it) for any deployment that is not strictly single-tenant on this host. /approve and /reject remain HMAC-gated regardless.
TLS enabled but mTLS NOT configured — no client certificate is requested, so the TLS transport admits any client; the sync endpoints (/api/v1/sync/push, /api/v1/sync/since) still refuse a peer that is not enrolled (AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1 lifts that). Set --mtls-allowlist for production peer-mesh deployments (red-team #231).
```

- **HTTP daemon, keyless non-loopback**: a keyless bind to a
  non-loopback address is refused at boot (`refusing to bind to
  non-loopback address ... without an API key`), exit 75 (`EX_TEMPFAIL`).
- **HTTP daemon, hard requirement**: with `AI_MEMORY_REQUIRE_API_KEY=1`
  a keyless bind is refused on every address, loopback included
  (`AI_MEMORY_REQUIRE_API_KEY is set`), exit 75.
- **HTTP daemon, mTLS**: client certificates apply only when
  `--mtls-allowlist` is passed (with `--tls-cert` and `--tls-key`).
- **HTTP daemon, what that means**: on the default configuration an
  unauthenticated local client can read: `GET /api/v1/memories` answers
  200 with no header at all. `X-Agent-Id` is self-asserted when no
  `api_key` is set, so a local client that names an agent in the
  self-asserted `X-Agent-Id` header can also link and delete that
  agent's memories (`POST /api/v1/links` 201,
  `DELETE /api/v1/memories/{id}` 200). An unsigned
  `POST /api/v1/memories` is refused `403 ATTESTATION_FAILED` by agent
  attestation (`AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` lifts it), and
  `POST /api/v1/agents` and `POST /api/v1/subscriptions` without an
  agent header are refused 403, so the first WARN line above states the
  keyless surface more broadly than a probe finds it. Even so,
  attestation and enrollment are not authentication; the default-on API
  key is #2046. Set `api_key` on anything but a single-user host.
- **Peer sync**: by default `/api/v1/sync/push` and `/api/v1/sync/since`
  refuse a peer that is not enrolled (`401 peer_not_enrolled`, #1789;
  `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1` lifts that gate). With
  `--mtls-allowlist` set, the TLS handshake also refuses a client
  without an allowlisted certificate; without it the TLS transport
  requests no client certificate.
- **Governance**: trusts registered agents for approvals. Adding an
  approver is the only way in.

## Authentication

### API key (HTTP)

Set via the `api_key` field in `config.toml` (`serve` has no
`--api-key` flag):

```toml
api_key = "long-random-string"   # e.g. pwgen -s 48 1
```

When `api_key` is set, every HTTP endpoint except `/api/v1/health`
enforces the key (when
the mTLS allowlist is enforced, the `/api/v1/sync/*` federation
endpoints additionally bypass the key check — they have already
cleared a stronger transport gate; see #702 and
[`docs/federation.md`](federation.html)). There is exactly one accepted
credential channel:

- Header: `x-api-key: <key>` — **the only** accepted channel.
- Query parameter: `?api_key=<key>` — **REMOVED at v1.0.0** (#2032 L1;
  deprecated at v0.7.0 by #1574). It no longer authenticates:
  `api_key_auth` reads the header and nothing else, so a query-only
  request is refused exactly as a credential-less one is. The daemon
  emits a once-per-process WARN naming the header alternative. Rotate
  any key that was ever sent in a URL — URL-embedded credentials leak
  into access logs, `Referer` headers, and proxy logs.

At v1.0.0, the API-key credential channel is the `x-api-key` header; the
`api_key` query parameter does not authenticate. Missing or invalid
credentials on authenticated routes ordinarily return **401**; source-IP
authentication backoff can return **429** (`{"error": "auth_backoff"}`
plus `Retry-After`, #2502). Route-specific authentication bypasses — the
mTLS-cleared `/api/v1/sync/*` lane above and `/api/v1/health` — remain
separately scoped.

Rotation: generate new key, update config, restart the daemon.
Clients have a grace period determined by their connection
lifetime — there's no in-flight rotation today.
This covers the HTTP API key only. Rotation of end-to-end content keys
(the `0x05` scope keys) is a separate mechanism: rewrap by default or a
full re-encrypt, on one resumable cursor, verify-then-swap, old key kept
until completion — see the rotation modes in
[`docs/design/E2E_FEDERATION_ENCRYPTION.md`](design/E2E_FEDERATION_ENCRYPTION.md).
Scope-key rotation is built by the Codex lane in #8278 slice E2; E1 has no
rotation path (a reader removal mints a new epoch, nothing is re-sealed).

### mTLS (Layer 1 + Layer 2)

Layer 1 enables HTTPS:

```bash
ai-memory serve \
  --tls-cert /etc/ai-memory/cert.pem \
  --tls-key  /etc/ai-memory/key.pem
```

`rustls` under the hood, no OpenSSL dep. PKCS#8 and RSA keys both
supported. Certificate expiry is the operator's responsibility; the
daemon does not notify on impending expiry.

Layer 2 adds a client-cert fingerprint allowlist:

```bash
ai-memory serve \
  --tls-cert /etc/ai-memory/cert.pem \
  --tls-key  /etc/ai-memory/key.pem \
  --mtls-allowlist /etc/ai-memory/peer-fingerprints.txt
```

Allowlist format: one SHA-256 hex fingerprint per line, optional
`:` separators, `#` comments. Any peer not on the allowlist cannot
complete the TLS handshake.

```
# peer-a.example.com
2F:79:84:AB:…:CD
# peer-b.example.com
7E:1B:FE:22:…:AA
```

## Data at rest

### SQLCipher encryption

Opt-in cargo feature. Replaces the bundled SQLite with SQLCipher
(AES-256 page encryption).

```bash
cargo build --release --no-default-features --features sqlcipher
```

Supply the passphrase via a root-readable file:

```bash
echo -n 'strong-passphrase' > /etc/ai-memory/db.key
chmod 0400 /etc/ai-memory/db.key
ai-memory --db-passphrase-file /etc/ai-memory/db.key <cmd>
```

The CLI reads the file into process-private state and does **not**
export `AI_MEMORY_DB_PASSPHRASE` (#3213 / the #2905 env-leak class),
so the passphrase cannot leak via `ps`, `/proc/<pid>/environ`, or
spawned children. Operators who need the env channel may set
`AI_MEMORY_DB_PASSPHRASE` themselves.

Defaults (page size, cipher, KDF iterations) match SQLCipher 4.x. To
open the DB manually: `sqlcipher ai-memory.db` + `PRAGMA key='…';`.

### Per-agent content keys never mint on a read (#3718)

Content sealed at rest (`AI_MEMORY_ENCRYPT_AT_REST` / `[encryption].at_rest`)
is keyed to a per-agent X25519 pair under the key directory
(`<agent_id>.x25519.priv`, mode 0600). The accessor is split:

- **Reads** (`encryption::load_keypair`, both decrypt arms of
  `open_content`) NEVER create key material. A missing `.priv` is the
  typed `KeyAbsent` error — distinct from an AEAD failure, because "your
  key is missing" is actionable and "wrong recipient" sends the operator
  hunting the wrong problem. The caller sees the class (`key_absent`) and
  the agent, never a path; the operator log (`security.encryption.keys`)
  names the expected file and the remedy (restore it from backup or the
  #3717 escrow). The row is untouched; it reads again the moment the key
  is back.
- **Writes** (`encryption::get_or_create_keypair`, the seal path only)
  mint exactly once, on the first write for an agent that has never had a
  key. A key directory that holds ARCHIVED material of a prior generation
  (`<agent_id>.x25519.{pub,priv}.<suffix>`) and no live key is a LOST key,
  not a new agent: the write is refused (`key_generation_gap`) rather than
  minting generation N+1 over it.

Before #3718 a read with the key file missing minted a fresh pair before
failing, masking the loss as "wrong key" and forking the key generation so
no single restore could heal the corpus.

### The at-rest key is escrowed at mint (#3717)

A lost `<agent>.x25519.priv` no longer means lost content. When a
deployment RECOVERY key is enrolled (`ai-memory keys init
--recovery-key-out <off-node-file>` mints an X25519 pair, writes the
private half to that file — created `0600`, for the operator to move
off-node — and enrolls the public half as `<key_dir>/recovery.x25519.pub`),
every at-rest key mint writes `<agent>.x25519.escrow` between the private
and the public half: the private half wrapped under the recovery public
key with the same `0x02` ECDH + HKDF + ChaCha20-Poly1305 envelope the
content uses, over the plaintext `agent_id || 0x00 || secret` so an
escrow cannot be replayed under another agent's name. Sealed rows, the
per-record DEK wrap and crypto-erase are unchanged.

`ai-memory keys recover --recovery-key <file>` reads the recovery private
half from that file only (a `0600` file channel, never argv), unwraps the
escrow, refuses when a present `.x25519.pub` disagrees with the unwrapped
secret (an escrow of another key generation), restores the private half
FIRST, and evicts the in-process key cache so the next read opens the
sealed rows again. `keys init` REFUSES to mint an at-rest key without an
enrolled recovery key; the seal path (`get_or_create_keypair`) still
mints bare for a deployment that never enrolled one, and says so on the
operator log — that is the `[encryption].at_rest = true`-without-escrow
posture the shape contract admits, and `keys status` reports the missing
escrow as recoverable so it can be backfilled.

Trust consequence, stated plainly: whoever holds the recovery private
file can decrypt every agent's at-rest content on that node. That is the
recoverability-over-confidentiality trade the standing rule requires (a
lost key must never mean lost memory), and it is declared in the
certification declaration (#3557), not silent. The guardian set
(`AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS`) is a signature quorum for the
identity-lineage recovery record, not a secret-sharing split of this
file; splitting the recovery secret is a separate, later decision.

### End-to-end scope envelope `0x05` (#8278)

The `0x02`/`0x03` envelopes seal content to ONE node's key, so federation
decrypts on the sender and re-seals on the receiver. The `0x05` scope
envelope seals content under a per-namespace **scope key** shared by the
namespace's reader set (3-agent vote (6def5ab6), decisions D1/D2): each row
has its own random DEK, wrapped under a per-record key derived from the
scope key; both AEAD operations bind the AAD role, the envelope format
version, the scope key id, the epoch, the row's `memory_id` and its
`namespace`, so a ciphertext moved to another row or namespace, or an
edited key id or epoch, fails authentication. The row version is NOT bound
(it moves on non-content writes and on federation merge without a
re-seal), so rollback or replay of an older envelope of the same row is
not detected in E1; that is the record-signing property of #8278 slice
E2. The scope key is
symmetric: any reader can write an envelope that opens, so the envelope
gives confidentiality and row binding, not writer authenticity; that is
record signing in #8278 slice E2. Opening a
`0x05` row needs that row binding: `open_content` without it refuses with
the typed `scope_envelope_refused` class (binding required), never a guess.
Each scope key is wrapped per reader node under its X25519 KEK, and
escrowed under the deployment recovery key at mint (mint refuses without
an enrolled recovery key). Records live in `<key_dir>/scope-keys/`, mode
`0600`, holding only wrapped keys, read without following links and
checked on the open descriptor. Every mint, reader add, reader removal and
supersede appends one entry to a hash-chained, append-only audit log next
to the records (who, what, previous and new epoch, time, recovery
fingerprint); a load that finds the log and the records disagreeing
refuses the namespace. A namespace is end-to-end exactly when its ledger
holds an epoch. Title, tags, metadata and namespace stay plaintext.
Crypto-erase (`0x04`) applies to `0x05` rows exactly as to `0x03`: the
DEK exists only in the column, so the marker destroys the record even for
a scope-key holder. This is #8278 slice E1: envelope, store, audit log and
escrow, with no sync path, so no `0x05` row or vector leaves the node.
#8278 slice E2 adds the federation sync path, the `/keys/scope` key pull,
withholding of embeddings of `0x05` rows from non-readers, refusal of a
non-`0x05` representation for an end-to-end namespace, and the
no-placeholder rule at the two open sites that today fall back to the raw
column when `open_content` refuses (`restored_cid_stamp`,
`archive_restore_inner`). Full contract and threat model:
[`docs/design/E2E_FEDERATION_ENCRYPTION.md`](design/E2E_FEDERATION_ENCRYPTION.md).

### File permissions

The daemon expects the DB file + WAL/SHM companions to be writable
only by the `ai-memory` user:

```bash
chown ai-memory:ai-memory /var/lib/ai-memory/*.db*
chmod 0600 /var/lib/ai-memory/*.db*
```

The bundled systemd unit enforces `ReadWritePaths=/var/lib/ai-memory`
and drops all capabilities.

### Backups

`ai-memory backup` writes SQLCipher-encrypted snapshots too when the
daemon is built with `--features sqlcipher`. The sha256 manifest
commits to the ciphertext, not the plaintext — verification works
without the passphrase.

## Input validation

Every write path validates:

- `agent_id` — regex `^[A-Za-z0-9_\-:@./]{1,128}$`. Rejects shell
  metacharacters, whitespace, control chars.
- `namespace` — rejects `..` segments (path traversal), caps length.
- `title` / `content` — length caps, HTML-safe (not stripped).
- `tags` — each tag validated against the same regex as above.
- `tier` / `scope` — whitelisted values only.
- `metadata` — JSON object, size capped.

Body-size limit: 2 MiB per request
(`DefaultBodyLimit::max(HTTP_BODY_LIMIT_BYTES)`,
`HTTP_BODY_LIMIT_BYTES = 2 * MIB` in `src/lib.rs`).

## Network hardening

### Bind address

```bash
ai-memory serve --host 127.0.0.1   # loopback-only (default)
ai-memory serve --host 0.0.0.0     # public (requires TLS + auth)
ai-memory serve --host 10.0.0.5    # specific interface
```

Never bind `0.0.0.0` without TLS + API key + mTLS.

Two related hardening knobs:

- `AI_MEMORY_REQUIRE_API_KEY=1` (#1458) — hard-refuse daemon start
  without an `api_key` on ANY bind host, including loopback. Use it
  on reverse-proxy / `--network=host` / `socat` deployments where
  the loopback host string does not reflect off-host reachability.
- `AI_MEMORY_ADMIN_HEADER_TRUST` (#1570) — default **off**: when
  admin ids are configured and the daemon has no request
  authentication (no `api_key`), a bare self-asserted `X-Agent-Id`
  naming an admin id is REFUSED admin-role resolution (boot emits a
  WARN naming the flag). Set truthy only on isolated / mTLS-fronted
  deployments to restore the legacy trust-the-header posture. The same
  gate covers BOTH the `require_admin` endpoints AND the read handlers
  that OR an admin flag past the per-row `scope=private` visibility
  filter (`/contradictions`, `/kg/query`, `/links/{id}`, `/archive`,
  `/pending`, `/taxonomy`) via the authn-gated `is_admin_caller_trusted`
  predicate (#1582), so a self-asserted admin header on a keyless
  deployment cannot read other tenants' private rows.
- Admin elevation under `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY` (#7707) —
  the `advisory` default (and `off`) keep ordinary identity decisions
  WARN-only, but admin elevation fails closed as soon as any per-agent key
  is enrolled: `is_admin_caller_trusted` and `require_admin` admit an
  allowlisted admin id only when the request presents that admin's own
  enrolled per-agent `X-API-Key` (even when `AI_MEMORY_MTLS_AGENT_BINDING` is
  enabled), and a shared-key `Claimed` admin is refused. Every
  `require_admin` refusal is the SAME generic `403 {"error":"admin role
  required"}` (same status, headers and body bytes for an unknown id and for
  an allowlisted-but-unattested admin), so a probe cannot enumerate the admin
  allowlist; the specific reason is only in the audit outcome
  `rejected_unattested_admin_identity` and the operator WARN. A keyless daemon
  is unchanged. Bind the admin's key with `ai-memory agents bind-api-key
  --agent-id <admin> --token-file <0600 path>` (live, no restart); boot WARNs
  for every admin id that has no enrolled key and refuses to start under the
  certified / asi-hard posture.

### Webhooks (SSRF-hardened)

The webhook dispatch path validates URLs before POSTing:

- `https://` required for every target, loopback included (#3705); a
  receiver behind a private PKI is trusted through `[subscriptions]
  ca_cert = "<PEM>"`, added to the public roots at boot (a file that does
  not read or parse refuses boot).
- Private-range IPv4 (10/8, 172.16/12, 192.168/16), IPv6
  unique-local, and link-local are rejected.
- DNS is resolved once per send; we do NOT follow redirects.
- HMAC-SHA256 signs every payload when a secret is supplied.

Subscribers can still receive malicious webhook-URL registrations —
review subscription inserts through governance if that's a concern.

### Sync peer push

`POST /api/v1/sync/push` is gated by the mTLS fingerprint allowlist
at the transport layer, and at v0.7.0 by **per-message Ed25519
signatures by default**: `AI_MEMORY_FED_REQUIRE_SIG=1` (#791 secure
default) rejects missing/invalid `X-Memory-Sig` headers with 401,
and `AI_MEMORY_FED_REQUIRE_NONCE=1` (#922 secure default) refuses
byte-for-byte replays via per-peer nonce freshness
(`X-Memory-Nonce`; nonces persist across restarts in the
`federation_nonce_cache` table, schema v51 / #1255). Peer
key enrollment is also required by default. The separate peer attestation
map (`AI_MEMORY_FED_PEER_ATTESTATION`) scopes authorship and namespaces.
Default-required namespace checks refuse inbound writes without that map
(#3582). With explicit peers configured, Standard warns and `asi-hard` refuses
boot if the map is absent; malformed maps also refuse hardened boot. Valid `{}`
permits boot while denying all peers. Shared identity key enrollment or its
read errors only warn in both postures. Standard retains the explicit
require-scope `0` opt-out; it does not disable other checks. Ordinary doctor
and capabilities expose the posture as described in
[federation hardening](federation.html#current-defaults-and-boot-posture-3582).
Never run the sync endpoint on a public network without mTLS.

## Governance

Policies are set per-namespace via `memory_namespace_set_standard`
(MCP) or directly in SQL. The per-action levels
(`crate::models::GovernanceLevel`) are:

- `any` — ungated (the allow-on-silence default for `write` /
  `promote`; see [`docs/governance.md`](governance.html)).
- `registered` — any registered agent.
- `owner` — only the row's authoring agent (the default for
  `delete`).
- `approve` — queue a pending action for the namespace's configured
  approver (`human`, `{"agent": "<id>"}`, or `{"consensus": N}` —
  `crate::models::ApproverType`).

An action that hits an `approve` policy returns `202 Accepted` with a
`pending_id`; approvers POST to `/api/v1/pending/{id}/approve`.

**Critical**: `consensus: N` requires **pre-registered agents**
(issue #216 / #234). Unregistered approvers cannot satisfy the
quorum. See `ai-memory agents register`.

## Audit trail

Every memory carries `metadata.agent_id` (immutable once written).
Governance actions log `decided_by`. The curator's rollback log
preserves every autonomous action as a reversible snapshot memory
in `_curator/rollback/<ts>`.

For compliance-grade audit, also:

- Enable daemon structured logs (the default filter is the bare level
  `info`, which is not limited to the `ai_memory` prefix, #3650) and ship to syslog.
  The `[logging]` sinks (file, stdout, syslog) filter on `[logging].level`
  plus the two `sqlx_postgres::options` credential floors at `error`, not on
  `RUST_LOG`; a target-prefixed value there such as `ai_memory=info` leaves out
  events whose targets sit outside `ai_memory`, except `error` events from those two floor targets.
- Enable Prometheus `/metrics` and scrape the full counter set.
- Retain `archive` memories (don't `archive purge`).

## Post-Quantum Cryptography (`#10521` Phases 1 & 2)

- **In transit:** Unified `aws-lc-rs` rustls `CryptoProvider` factory with named fail-closed profiles (`[tls].profile` / `AI_MEMORY_TLS_PROFILE`: `interop` default offering `X25519MLKEM768` first; `cnsa2` opt-in enforcing TLS 1.3 ONLY + `MLKEM1024` ONLY + `TLS_AES_256_GCM_SHA384` ONLY + `sha384:` certificate pins; `classical` opt-in).
- **At rest:** Post-quantum **Envelope v3 (`0x06`)** (`ML-KEM-1024 -> HKDF-SHA-384 -> AES-256-GCM`, per-record DEK with `(version=3, suite_id, agent_id, memory_id)` AAD binding, `reseal_v2_to_v3`, `KemKeyStore` trait boundary, and SHA-384 backup manifest digests). Crypto-erase (`0x04`) covers `CRYPTO_ERASABLE_ENVELOPE_VERSIONS` (`0x03`, `0x05`, and `0x06`).
- **Claims discipline (rule C45):** Ed25519 remains the operational signature suite; ML-DSA-87 signatures, re-anchor runtime, and CBOM ship in Phases 3 & 4, and X.509 ML-DSA certificate verification awaits upstream `rustls`. See [`docs/security/post-quantum-cryptography.md`](security/post-quantum-cryptography.md).

## Responsible disclosure

If you find a security vulnerability, please:

1. **Do not** open a public issue.
2. Email **security@alpha-one.mobi** with details. Encrypt to the key
   listed on our releases page if the impact is severe.
3. We aim to acknowledge receipt within 48 hours and ship a fix within
   7 days for CRITICAL issues (per the severity rubric). We'll credit
   reporters who wish to be credited.

Our bug bounty program is documented at <https://alphaonedev.github.io/ai-memory-mcp/security>.
