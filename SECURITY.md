# Security Policy

What the v1.0.0 GA candidate certifies and what it does not claim: see the [certification scope statement](docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262) (#8262).

ai-memory is a substrate for persistent AI/agent memory. Customers and AgenticMem prospects deploy it in regulated environments. Security disclosures are taken seriously.

## Supported versions

| Version    | Supported |
|------------|-----------|
| v1.0.x     | ✅ Active (current published line — `v1.0.0` GA shipped 2026-12-12, `v1.0.1` Patch 1, `v1.0.2` Patch 2, `v1.0.3` Patch 3, `v1.0.4` Patch 4, `v1.0.5` Patch 5 on schema `v109`) |
| v0.10.x    | ✅ Active (prior minor release — `v0.10.0`, 2026-07-12, the `warn-carrier` line) |
| v0.9.x     | ❌ End of life (upgrade to `v1.0.x`) |
| v0.8.x     | ❌ End of life (upgrade to `v1.0.x`) |
| v0.7.x     | ❌ End of life (upgrade to `v1.0.x`) |
| v0.6.4     | ⚠️  Security fixes only (transitioning out of LTS post-v1.0 ship) |
| v0.6.3.1   | ❌ End of life |
| v0.6.3 and earlier | ❌ End of life |

With the `v1.0.x` line shipped (`v1.0.0` GA + `v1.0.1` Patch 1 + `v1.0.2` Patch 2 + `v1.0.3` Patch 3 + `v1.0.4` Patch 4 + `v1.0.5` Patch 5), active security support covers the two most recent minor lines (`v1.0.x` and `v0.10.x`). Report vulnerabilities against `v1.0.x` (`main` / release branch); older `0.x` lines should upgrade through `v0.10.0` (`warn-carrier`) to `v1.0.x`.

## Federation namespace authorization correction (#3582)

Peer key enrollment, per-message signatures and nonce freshness are required
by default. Namespace permission is a separate check: the default-on
`AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` now refuses inbound writes
when `AI_MEMORY_FED_PEER_ATTESTATION` is absent. Configure explicit scopes
for each peer. With explicit outbound peers or inbound bindings,
`asi-hard` refuses boot on an absent map; invalid maps also refuse hardened boot.
Standard warns. Valid `{}` permits boot while denying all peers. Shared identity
key enrollment or its read errors only warn in both postures.
Only Standard permits the existing explicit namespace opt-out (`=0`), which
does not disable identity or signature checks. Ordinary doctor remains
runnable. See [federation posture and capabilities](docs/federation.md#current-defaults-and-boot-posture-3582).

## v0.9.0 secure-default changes (BREAKING) — operator action may be required

v0.9.0 ships a 49-fix security/code-review hardening pass ([#1885](https://github.com/alphaonedev/ai-memory-mcp/issues/1885)–[#1935](https://github.com/alphaonedev/ai-memory-mcp/issues/1935)); the two write-path-wide defaults below have already flipped in this release. Operators upgrading from v0.8.x must review these:

| Change | New default | Migration |
|--------|-------------|-----------|
| **#1751** Store-path agent attestation (surface-scoped by **#1985**) | **required by default on the HTTP direct-write surface** — an unsigned HTTP `POST /api/v1/memories` (+`/bulk`) is **rejected** (`403 ATTESTATION_FAILED`) instead of landing `attest_level="claimed"`. The MCP `memory_store` and CLI `store` operator-as-actor surfaces stay **permissive** by default (unsigned → `claimed`). `=1` forces strict everywhere, `=0` permissive everywhere; a forged signature is rejected on every surface regardless | sign writes (`ai-memory store --sign` with a keypair bound via `ai-memory agents bind-key`), or set the explicit opt-out `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` |
| **#1885** / **#1924** Mandatory-hook-presence enforcement gate | now consulted on BOTH the MCP write path and the HTTP write path (was MCP-only, closing a silent-bypass gap where an HTTP write never saw a configured mandatory hook) | inert unless `AI_MEMORY_HOOKS_ENFORCE_MODE=enforce` is configured; no operator action needed otherwise |
| **#1919** `bulk_create` | now attestation-gated per row, mirroring the #1751 single-write requirement | ensure every row in a `bulk_create` batch carries a valid attestation, or use the `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` opt-out |
| **#1920** Federation approval authorship | an inbound federated PENDING approval must be attributed to the peer's registered approver | no operator action unless you were relying on unauthenticated cross-peer approvals (not a supported posture) |
| **#1921** `team`/`unit`/`org` visibility scope | scope hierarchy now enforced correctly (was over-broad across the subtree) | review namespace ACLs if you depended on the pre-#1921 broader visibility |
| **#1923** `skill_register` `folder_path` import | canonicalized + confined under the configured root; symlinks inside the imported tree are refused | ensure skill-import trees do not rely on symlinks pointing outside the root |

## v0.8.0 secure-default changes (BREAKING) — operator action may be required

v0.8.0 flips several defaults to fail-closed/secure postures. Operators upgrading from v0.7.x must review these:

| Change | New default | Migration |
|--------|-------------|-----------|
| **#1794** `ai-memory sync` validates peer TLS certs | was accept-any → now CA-validated | pass `--ca-cert <pem>` for self-signed peers, or `--insecure-skip-server-verify` to opt out |
| **#1789** Federation requires peer enrollment | unset is now strict (was permissive) | enroll peers, or set `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT=0` during rollout |
| **#1780** `import`/`mine` default `--on-conflict version` | no more silent `(title,namespace)` clobber | pass `--on-conflict overwrite` to restore old behavior |
| **#1774** Consolidation requires embeddings on both sides | prevents destructive Jaccard-only merges | ensure embedder configured before consolidating |
| **#1734** Mandatory-hook presence enforcement | opt-in via `AI_MEMORY_HOOKS_ENFORCE_MODE=enforce` (+ `[hooks].required_events`) | default `off` = byte-unchanged; missing required hook → `503` only under `enforce` |
| **#1796** HTTP Human-arm approval gate | self-approval + unregistered approver now **unconditionally** blocked on the HTTP surface | register a distinct approver; never self-approve Human-gated actions |
| **#1718** Federated action-state transitions require an inner per-transition signature | `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG=1` (fail-closed) | set `=0` for heterogeneous-rollout windows |

## v1.0.0 secure-default changes (BREAKING) — operator action may be required

v1.0.0 flips the federation-receive and federation-transport lanes to fail-closed. Federation inbound IS the network surface, and federation replicates **plaintext** memory content (it is **not** end-to-end encrypted — see the posture note below and the [certification scope statement](docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262)), so these defaults matter. Each is revertible during a peer-enrollment / heterogeneous-rollout window via the named escape hatch; every one is PINNED on (no-disable) under `AI_MEMORY_SECURITY_PROFILE=asi-hard`.

| Change | New default | Migration |
|--------|-------------|-----------|
| **#2448** `ai-memory sync-daemon --insecure-skip-server-verify` is REFUSED | `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY=1` (fail-closed) | pass `--ca-cert <peer-ca.pem>` for a self-signed / private-CA peer, or set `AI_MEMORY_FED_PEER_FINGERPRINTS` to pin the peer server cert by SHA-256 (strongest). Only for a rollout window: `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY=0` — settable BEFORE the upgrade, and REFUSED under `AI_MEMORY_SECURITY_PROFILE=asi-hard`. The #1794 row above named this flag as an opt-out; it is no longer sufficient on its own. |
| **#2477 / #3705** A federation peer URL that is not `https://` is REFUSED at boot (everywhere, including loopback) | `https://` required unconditionally (`AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS=1` removed and refuses boot in every posture) | Migrate all federation peers (including localhost dev meshes) to `https://` with `--ca-cert` or `AI_MEMORY_FED_PEER_FINGERPRINTS` SHA-256 pinning. Under `#3705`, `http://` federation peers are refused unconditionally — even on loopback — and setting `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS=1` is a removed downgrade path that refuses boot in every posture (`enforce_no_downgrade_paths`). |
| **#1801→#1954** Inbound relayed MEMORY content attestation | `AI_MEMORY_FED_REQUIRE_WRITE_SIG=1` (was `0`/permissive through v0.10.0) | UNSET now resolves STRICT: an honored third-party relayed memory without a valid `metadata.write_signature` over the `SignableWrite` envelope is refused (DLQ cause `unenrolled_author_strict`). Enroll each origin author's Ed25519 key at every receiving node, or set `=0` as a staged-rollout bridge. Self-authored relays stay faith-based. A forged signature is rejected unconditionally regardless of the flag. |
| **#1801→#1954** Inbound relayed SIGNAL author attestation | `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG=1` (was `0`/permissive through v0.10.0) | signal-lane sibling of the write-sig flip; UNSET resolves STRICT (an unenrolled `from_agent` is per-signal skipped). `=0` reverts for a rollout window. |
| **#1936** Inbound federated commit-checkpoint RESOLUTION signature | `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG=1` (fail-closed) | a resolved checkpoint is an authority-granting write; an unsigned / non-enrolled resolution is per-item skipped. `=0` for a heterogeneous-rollout window. |
| **#1947** Cross-node governance `policy_version` staleness | `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=1` (refuse a DETECTED-stale push) | a push advertising a strictly-lower `sender_policy_seq` is refused `409 stale_policy_version`; an ABSENT/undeterminable epoch is fail-OPEN (existing federation is not hard-refused). `=0` accepts stale-policy pushes during a deliberate heterogeneous-governance rollout. |
| **#3199** `restore` verifies an operator-signed manifest | an unsigned / legacy manifest is REFUSED; a bare `restore --from <dir>` is REFUSED | take a fresh `backup` after upgrading (it signs with the operator key; create one with `ai-memory rules keygen`). Name the backup with `--snapshot <id>` or pass `--latest`. A legacy backup restores with `--allow-unsigned-manifest` under the standard posture only. See the trust model below. |
| **#2447 / #3582** Inbound WRITE namespace confinement (Layer 2) | `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=1` (fail-closed for an ENROLLED peer that declares no scope, **and for an ABSENT peer-attestation map**) | With the default-on namespace requirement, inbound namespace mutations are refused when `AI_MEMORY_FED_PEER_ATTESTATION` is absent — not writes only: the same absent-map decision governs the by-id (deletions / archives / restores), pending-governance and namespace-metadata lanes, on both backends. Configure a peer allowlist with the intended namespaces. Standard permits the explicit `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0` legacy opt-out; a configured map remains binding at `=0`, and `asi-hard` forbids disabling the requirement. An enrolled peer with empty `allowed_namespaces` must declare its real scope (or `["**"]` for a deliberate per-peer allow-all); `=0` is a fleet-wide rollout window (NOT a header-less / unenrolled anonymity grant — those shapes are refused unconditionally). Per-posture truth table: [federation posture and capabilities](docs/federation.md#current-defaults-and-boot-posture-3582). |

**Known posture notes (by design — not vulnerabilities):**
- **Store-path agent attestation is REQUIRED by default on the HTTP direct-write surface** (`AI_MEMORY_REQUIRE_AGENT_ATTESTATION` unset → an unsigned HTTP `POST /api/v1/memories` (+`/bulk`) is **rejected**, `403 ATTESTATION_FAILED`, rather than landing `attest_level="claimed"`). The MCP `memory_store` and CLI `store` operator-as-actor surfaces stay **permissive** by default (surface-scoped by #1985, correcting the v0.9.0 require-everywhere default that was unsatisfiable on MCP hosts — #1981); `=1` forces strict everywhere, `=0` permissive everywhere. See the table above (#1751/#1985). `metadata.agent_id` is a *claimed* identity even under attestation — do not use it for authorization decisions without checking `attest_level`.
- **Federation is NOT end-to-end encrypted — it replicates PLAINTEXT content.** The federation transport is mutually authenticated TLS (`rustls` via the unified `aws-lc-rs` provider: `interop` default offers TLS 1.3 preferred with a TLS 1.2 floor and hybrid `X25519MLKEM768` key exchange; `cnsa2` opt-in enforces TLS 1.3 ONLY + `MLKEM1024` ONLY + `TLS_AES_256_GCM_SHA384` ONLY + `sha384:` certificate pins; `classical` opt-in restricts key exchange to classical ECDHE; see [`docs/security/post-quantum-cryptography.md`](docs/security/post-quantum-cryptography.md)), but the memory *content* travels as cleartext **inside** the TLS session and lands in cleartext on every receiving, enrolled, in-scope peer. The #228 at-rest envelope (below) is an at-rest primitive and is **not** applied across the federation wire. Do not federate content across a trust boundary you would not hand the cleartext to. End-to-end content encryption across federation (per-namespace scope keys, a per-record content key wrapped to each reader with X25519, envelope version 0x05, sealed on the wire, reader-scoped, with key rotation) is in scope for v1.0.0 GA and is delivered by [#8278](https://github.com/alphaonedev/ai-memory-mcp/issues/8278); it is not live today, and its certification is issued only when #8278 has landed on release/v1.0.0 with its tests green. Federation content is not end-to-end encrypted today (mTLS transport only); the end-to-end content encryption status is stated only in the [certification scope statement](docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md#certification-scope-statement-for-the-v100-ga-candidate-8262). This is the stated rationale for the v1.0.0 `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY` (#2448) and plaintext-peer-refusal (#2477) secure defaults above. See [`docs/encryption.html`](docs/encryption.html).
- **At-rest content encryption (#228, #10521 Phase 2)** is wired on both backends but **off by default** (verbatim plaintext); enable with `AI_MEMORY_ENCRYPT_AT_REST=1` (or the TOML setting `[encryption]` / `at_rest = true` — there is no `[storage] encrypt_at_rest` field, and the `encrypt_at_rest` key on a `[audit.compliance.*]` preset is an advertisement whose enforcement this control supplies). It is an application-layer per-memory **content**-only envelope (title / tags / metadata stay plaintext): classical `0x02`/`0x03` ChaCha20-Poly1305 / X25519 / HKDF-SHA256 envelopes, `0x05` scope envelopes, and `#10521` Phase 2 post-quantum **Envelope v3 (`0x06`)** (`ML-KEM-1024 -> HKDF-SHA-384 -> AES-256-GCM` with per-record DEK and `(version=3, suite_id, agent_id, memory_id)` AAD binding, plus `reseal_v2_to_v3` upgrade path), independent of the SQLCipher build — so it works on plain SQLite *and* Postgres (the two are orthogonal and compose). Fail-closed on write when enabled without an `agent_id` to key to, and on read when the keying material is missing. Whole-database at-rest encryption (SQLCipher `PRAGMA key`, AES-256) is a **separate** primitive that requires a `--features sqlcipher` build — **the stock binary is sqlite-bundled and ships no SQLCipher**. Crypto-erase (per-record key destruction) applies to `CRYPTO_ERASABLE_ENVELOPE_VERSIONS` (`0x03`, `0x05`, and `0x06`) on an encryption-enabled deployment; see [`docs/security/crypto-erase.md`](docs/security/crypto-erase.md) and [`docs/security/post-quantum-cryptography.md`](docs/security/post-quantum-cryptography.md).
- **Post-quantum cryptography claims boundary (`#10521`, rule C45):** Phases 1 & 2 ship `aws-lc-rs` TLS profiles (`interop` with `X25519MLKEM768`, fail-closed `cnsa2` with `MLKEM1024` + `TLS_AES_256_GCM_SHA384` + TLS 1.3 + `sha384:` pins), Envelope v3 (`0x06` ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM), `KemKeyStore`, and SHA-384 backup manifest digests. Ed25519 remains the present operational signature suite (Phases 3 & 4 add ML-DSA-87 application signatures, re-anchor runtime, and CBOM; X.509 ML-DSA certificate verification awaits upstream `rustls`). Do not describe this release as full CNSA 2.0 conformant.
- **Hardened `asi-hard` posture (`AI_MEMORY_SECURITY_PROFILE=asi-hard`).** For procurement-tier deployments, this named posture engages a NO-DISABLE contract: at boot it PINS a fixed set of fail-closed security knobs ON and REFUSES to boot if an operator set any pinned knob below its hard floor. The pinned SSOT (`src/security_profile.rs::KNOBS`) is **41 knobs** — `AI_MEMORY_SECRET_SCREEN_MODE=refuse`, `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`, `AI_MEMORY_FED_REQUIRE_WRITE_SIG`, `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG`, `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG`, `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG`, the four OUTER federation-TRANSPORT gates added by [#3033](https://github.com/alphaonedev/ai-memory-mcp/issues/3033) — `AI_MEMORY_FED_REQUIRE_SIG` (per-message Ed25519 signature), `AI_MEMORY_FED_REQUIRE_NONCE` (per-message nonce freshness), `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT` (the inbound `X-Peer-Id` must resolve to an enrolled key) and `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` (inbound-write namespace confinement), all four already default fail-closed so pinning them only removes the ability to DISABLE them — `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`, `AI_MEMORY_CID_ENFORCE`, `AI_MEMORY_REQUIRE_ROLLBACK_CHECK`, `AI_MEMORY_REQUIRE_WITNESS`, `AI_MEMORY_REQUIRE_CAUSE_BINDING`, `AI_MEMORY_REQUIRE_ROLE_SEPARATION`, `AI_MEMORY_REQUIRE_IDENTITY_LINEAGE`, `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY=1`, `AI_MEMORY_DB_SYNCHRONOUS=FULL`, and `AI_MEMORY_MIGRATION_REQUIRE_CORE_TABLES=1` ([#3113](https://github.com/alphaonedev/ai-memory-mcp/issues/3113) — the first SCHEMA-INTEGRITY pin: a migration REFUSES to stamp a schema version whose ladder-created core relations were lost, rather than merely warning) — plus the two permissive-inverse pins whose hard floor is that the knob be ABSENT / non-truthy: `AI_MEMORY_ALLOW_SCHEMA_AHEAD` (must be unset) and `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS` (must be non-truthy) — plus the three #3168 residual #3033 knobs: `AI_MEMORY_PERMISSIONS_MODE=enforce`, `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` (hatch CLOSED), `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=1` — plus the two #3201 federation escape hatches: `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` (hatch CLOSED) and `AI_MEMORY_FED_CERT_PEER_BINDING=enforce` (documented `standard` unset default stays Warn) — plus the [#3124](https://github.com/alphaonedev/ai-memory-mcp/issues/3124) `AI_MEMORY_UNSTAMPED_MUTATION=refuse` (a caller-scoped mutation of an UNSTAMPED, legacy-unowned row is refused on every funnel of both backends; documented `standard` default stays `warn`) — plus the two [#3813] secret-FILE lax-perms hatches whose hard floor is that the knob be ABSENT / non-truthy: `AI_MEMORY_STORE_URL_FILE_ALLOW_LAX_PERMS` (#1927 store-url file channel) and `AI_MEMORY_AGENT_API_KEY_FILE_ALLOW_LAX_PERMS` (#3781 per-agent api-key token file) — plus `AI_MEMORY_REQUIRE_FORENSIC_SINK=1` (fail-closed off-host forensic audit sink requirement) — plus `AI_MEMORY_MTLS_AGENT_BINDING=enforce` (#8357 / #10719 — mTLS client-certificate↔agent binding; fails closed on mTLS listeners without a binding map and stays inert on non-mTLS listeners) — plus the seven #10830 (`STD5-P1-5`) permissive escape-hatch pins (must be UNSET / non-truthy): `AI_MEMORY_FED_TRUST_BODY_AGENT_ID`, `AI_MEMORY_FED_SYNC_TRUST_PEER`, `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS`, `AI_MEMORY_CAPABILITY_FILE_ALLOW_LAX_PERMS`, `AI_MEMORY_ALLOW_LINEAGE_REGRESSION`, `AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL`, and `AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS` — plus `AI_MEMORY_REQUIRE_API_KEY=1` and `AI_MEMORY_INFERENCE_EGRESS=loopback-only` (non-`allow`) (#10830 `STD5-P2-12`). The enumeration above is the whole set; it is pinned name-by-name against `KNOBS` by `src/security_profile.rs::tests::pinned_knobs_doc_table_matches_the_knobs_ssot_exactly` and the count by the `ASI_HARD_PINNED_KNOB_COUNT` rule in `scripts/check-docs-vs-ssot.sh`. It additionally bridges `[governance].require_operator_pubkey = true`. The canonical deploy template is `docs/deploy/asi-hard.env`.
- **The curator daemon reads across all tenants** (`bypass_visibility`, admin-class) to perform background maintenance (reflect/consolidate/decay). Treat curator credentials as root-equivalent; it is C8-allowlist-gated in CI but is a privileged in-process actor.
- **Namespace governance is allow-on-silence (#1569)**: a namespace with no configured standard defaults to `write/promote: Any`. `enforce` permissions mode does nothing until you install rules / namespace standards. Configure explicit standards for production / multi-tenant namespaces.

## Keyless loopback threat model (#7251)

By default, `ai-memory serve` binds `127.0.0.1` over TLS without a configured `api_key`. Keyless non-loopback binds (`0.0.0.0`, `::`, LAN IPs) are **refused at boot** (`api_key_bind_guard`, exit 75), and `AI_MEMORY_REQUIRE_API_KEY=1` refuses keyless binds on every address including loopback.

- **First-boot bootstrap key (`#7251`, prerequisite for `#2046`).** On the first keyless loopback boot, the daemon atomically generates a 256-bit random API key into `<key_dir>/loopback-api-key` (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`, owner-only), prints it **once** to stderr, and emits a WARN announcing that **`v1.1.0` flips API-key authentication ON by default** even on loopback (`#2046`). Subsequent boots keep the existing file untouched (not yet enforced in v1.0.x; pre-minted for v1.1.0 #2046 or manual adoption into config.toml), refusing symlinks, non-regular files, or group/world-accessible modes, and **never log or print the key again**. Explicit `api_key` in `config.toml` and non-loopback refusals are unchanged.
- **Local-process attacker.** While keyless loopback remains active in `v1.0.x`, **any local process on the same host** that can connect to `127.0.0.1:<port>` (including other local UIDs or unisolated containers sharing `--network=host`) can invoke privileged HTTP endpoints without a bearer key; reverse proxies or `socat` forwarders that present loopback to the daemon expose that keyless surface off-host. `/approve` and `/reject` remain HMAC-gated regardless. For any shared host or off-host exposure, configure top-level `api_key` in `config.toml`, set `AI_MEMORY_REQUIRE_API_KEY=1`, and enroll per-agent API keys (`#2044`).
- **Cross-origin browser requests denied.** The HTTP router mounts a restrictive default `CorsLayer::new()` (`src/lib.rs`) with **no allowed origins** (no `Access-Control-Allow-Origin` header, no wildcard CORS) and serves TLS on every bind (`#3705`), so cross-origin browser scripts cannot read responses or pass CORS preflight checks for JSON/authenticated requests against the loopback daemon.

## Wake-hub / rust-a2a sidecar threat model (#3578)

The wake hub is a same-host, content-free hint plane. It is **not** an authority over ai-memory data: the hub process never opens the store, never sees a memory body, and never becomes a write principal. Can an agent use the sidecar to bypass ai-memory's controls? Four exposures, with the control for each:

| Exposure | Control | Residual |
|----------|---------|----------|
| Exfiltration after an authorized read | Recall-observation ledger + per-agent API-key binding + quotas | Detectable, **not preventable** once the principal was authorized to read |
| Oversight gap on ephemeral coordination | Frames are `{inbox_row_id, namespace, sender, digest, seq}` ≤ 256 B; no `content`/`title`; inbox row + ≤60 s backstop is the record | Coordination *existence* is observable; the body never rides the hub |
| Laundered injection through an agent that trusts A2A input | A hub delegation (`a2a-hub/join/v1`) is refused as a caller identity or write authority; SDK-edge screen on A2A payloads (v1.1.0 BabelTele, item 6) | An agent that treats a wake as a command is that agent's bug |
| Hub-process compromise | Distinct `User=ai-memory-hub` / launchd `UserName`; `InaccessiblePaths=/var/lib/ai-memory`; `RestrictAddressFamilies=AF_UNIX` (TCP only behind an operator `--tcp` drop-in that is **not** shipped). Pins: `tests/wake_hub_process_isolation_3578.rs` | Compromised hub can drop/delay hints. It cannot mint identities or reach the store |

Packaging: `packaging/systemd/ai-memory-wake-hub.service` and `scripts/templates/dev.alphaone.ai-memory.wake-hub.plist`.

## Backup and restore trust model (#3199, v1.0.0)

`ai-memory restore` replaces the live database, so it is an apply path: it must not publish bytes that nobody vouches for. Before #3199 a backup manifest was a sha256 of its snapshot written next to it, and anyone who could write the backup directory could replace both files; `restore` then picked the newest file by modification time, which the same writer controls.

| Threat (writer of the backup directory, no key) | Control |
|---|---|
| Swap the snapshot and rewrite the manifest to match | `backup` signs the manifest with the **operator key**. The signature covers every field `restore` decides on, including the snapshot's sha256 and **file name**. `restore` verifies it against the operator public key it resolves itself (`AI_MEMORY_OPERATOR_PUBKEY`, then the key directory). It never trusts a key the manifest carries. |
| Write a fresh unsigned manifest | Refused by default. `--allow-unsigned-manifest` accepts one under the standard posture, with a WARN and a forensic audit row. Under `asi-hard` it is refused. |
| Sign with their own key, or keep half a signature | Refused. No flag accepts a signature that does not verify. |
| Rename an older signed pair to look newer | Refused: the signed name must match the file. |
| Steer the choice with modification times | There is no mtime choice any more. A `--from` directory needs `--snapshot <id>` or `--latest`. `--latest` orders by the SIGNED creation time among manifests that verify, and a candidate that fails verification makes it refuse, naming the file. |
| Plant future-dated files so rotation deletes real backups (#3604) | Rotation counts and orders only verified backups, and never deletes a file it cannot verify. |
| Restore a manifest-less file (`.bak`, `.pre-restore`, `.pre-repair`) | Only with `--skip-verify`, which WARNs and writes an audit row under the standard posture and is refused under `asi-hard`. |

**Manifests stay beside their snapshots.** This is a deliberate deviation from the original "move the manifest out of the backup directory" fix line (5-agent vote `51c21dfd`, Q6, acknowledged by the Conductor). Once a manifest is signed and the verification key is resolved out of band, where the manifest is stored adds no integrity: an attacker who can write the directory can still delete a backup, but cannot make a forged or altered one restore.

**Scope.** `backup` / `restore` are SQLite-only; a PostgreSQL store is refused by design, and PostgreSQL disaster recovery (`pg_dump`, PITR) is outside the product (see `docs/production-deployment.md`). `ai-memory doctor --posture enterprise-federation` includes a backup-signing row: the operator public key must resolve and any local operator signing key must match it (N/A on PostgreSQL). An unsigned or legacy restore is on the certification standard's NOT CERTIFIED list.

**Residuals.** A writer of the directory can delete backups: keep copies off-host. The signing key is the operator key, so whoever holds it can mint a backup that restores. The durability of a new backup (#3605) is reported as `durable` in `backup --json`; on a filesystem where the directory fsync fails, older backups are not rotated and `asi-hard` exits non-zero. The refresher (`ai-memory-wake-hub-refresh.service`) is the unit that opens the store; it runs as `User=ai-memory` and `install(1)`s the 0600 snapshot as the hub uid. Red-team acceptance cases live on [#3473](https://github.com/alphaonedev/ai-memory-mcp/issues/3473). The certification-standard rows are `docs/reviews/AI-MEMORY-V1.0.0-MISSION-CRITICAL-CERTIFICATION-STANDARD-2026-09-09.md` §0.6.

## Reporting a vulnerability

**Do NOT open a public GitHub issue for a vulnerability report.** Report privately via one of:

1. **GitHub Security Advisory** (preferred):
   [github.com/alphaonedev/ai-memory-mcp/security/advisories/new](https://github.com/alphaonedev/ai-memory-mcp/security/advisories/new)
2. **Email**: `security@alpha-one.mobi`
   - GPG key fingerprint: published at [alpha-one.mobi/.well-known/security.asc](https://alpha-one.mobi/.well-known/security.asc) (when available)
   - Otherwise email plaintext with subject line `[ai-memory security]`

Include:
- Affected version (output of `ai-memory --version`)
- Reproduction steps or proof-of-concept
- Impact assessment (data exposure, denial of service, integrity compromise, etc.)
- Suggested severity (see rubric below)
- Whether you intend to disclose publicly and on what timeline

## Response SLA

| Step | Target |
|------|--------|
| Acknowledge receipt | ≤ 48 hours |
| Initial severity assessment | ≤ 5 business days |
| Coordinated fix in code | severity-dependent (see rubric) |
| Public disclosure + CVE | ≤ 90 days from acknowledgment (coordinated) |

If 48-hour acknowledgment is missed, escalate by replying to your original report — we monitor that thread.

## Severity rubric + fix windows

| Severity | Definition | Fix window |
|---|---|---|
| **CRITICAL** | Remote code execution, audit-chain forgery, unauthenticated data exfiltration, cross-organization federation bypass | ≤ 7 days |
| **HIGH** | Auth bypass, signature verification bypass, substrate boundary bypass (§16 violations) | ≤ 30 days |
| **MEDIUM** | Information disclosure with limited blast radius, denial-of-service requiring authenticated access | ≤ 60 days |
| **LOW** | Style, code-quality, hardening opportunities with no exploitable impact | next release |

Severity is finalized by AlphaOne after triage; reporters may appeal via the security email thread.

## Disclosure timeline

1. **T-0**: vulnerability reported privately
2. **T+48h**: acknowledgment
3. **T+5d**: severity assessment + fix-eta
4. **T+fix-window**: coordinated patch released (versions per support table)
5. **T+90d max**: public disclosure with CVE assignment

If AlphaOne cannot ship a fix within the window, reporters may publicly disclose at T+90d with prior written notice. We will coordinate on the disclosure date and assist with CVE assignment.

## Out of scope

- Vulnerabilities in dependencies (file with upstream; we will coordinate on patch release once upstream fixes)
- Theoretical attacks requiring physical access or pre-existing root access
- Self-DoS via misconfiguration (operator-level error)
- Findings on releases past their EOL (see support table)

## Hall of fame

Reporters of CRITICAL or HIGH severity vulnerabilities, with their consent, are recognized in:
- The relevant CVE advisory
- The release notes for the fix release
- [`docs/security/hall-of-fame.md`](docs/security/hall-of-fame.md) (when populated)

No monetary bounty at present; recognition only.

## Audit attestation

ai-memory ships substrate-attested forensic surfaces:
- Ed25519-signed `memory_links.signature` column on every link write (G12 closure, v0.7.0)
- Hash-chained `signed_events` row-level append-only audit table
- `audit.rs` JSONL emitter with monotonic sequence across daemon restart (F2 closure, Round-2)
- `ai-memory verify-reflection-chain <id>` — procurement-grade evidence packet generator (v0.7.0 L1-3)
- `ai-memory export-forensic-bundle --memory-id <id>` — tamper-detection bundle (v0.7.0 L2-5)

Vulnerability reports involving the audit chain are CRITICAL severity by default.

**Honest tamper-evidence boundary (do not overclaim).** On an OSS build these surfaces provide tamper-**EVIDENCE**, not tamper-**PROOF**. The cross-row hash chain detects an in-place edit or a middle-of-chain deletion; the #1850 off-table forensic watermark + the #1873/#2202 head-hash anchor detect tail truncation and a same-length whole-suffix rewrite spanning the anchored row. Residuals that remain **by design**: an interior / mid-suffix rewrite *below* the anchored row, and a rewrite of the up-to-63 un-anchored rows *above* the last watermark, are NOT caught by the in-DB verdicts. An **imaged-disk attacker** who snapshots the DB and its sibling anchor together defeats the open-time rollback-evidence check (#1946) — so the rollback control is ESTIMABLE, not ATTESTABLE; whole-host resistance needs a TPM2 NV counter or an off-host anchor. Run with an enrolled audit-witness key + off-host `AI_MEMORY_LOG_SINK=syslog` shipping for the strongest evidence. Full statement: [`docs/security/audit-trail.md`](docs/security/audit-trail.md) §Threat model and [`docs/security/audit-trail-coverage.md`](docs/security/audit-trail-coverage.md).

**Who reviews v1.0.0.** The v1.0.0 security review is the AI-NHI multi-agent review described in [`ROADMAP.md`](ROADMAP.md) §27 Gate 3. A named third-party audit remains a later aspiration; it is not claimed as completed and is not required for this GA. ROADMAP §11.6's "public security audit by named third-party firm" line is explicitly superseded for the v1.0.0 epic (ROADMAP.md:994) and carries forward as the v1.x+ aspiration only.

## Caller authority — one resolver beneath every handler (#3549, v1.0.0)

Every MCP `tools/call` and every HTTP request resolves ONE
`identity::authority::Authority { principal, binding, admin }` at its dispatch
chokepoint (the `TOOL_DISPATCH_TABLE` arm in `src/mcp/mod.rs`; the
`authority_layer` middleware composed inside `api_key_auth` in `src/lib.rs`)
BEFORE any handler runs. The constructor is private, so a handler cannot mint
a wider authority than the chokepoint resolved. The resolver is fail-closed on
an unauthenticated principal: an unusable configured `AI_MEMORY_AGENT_ID`
refuses every MCP tool call, and a present but malformed / reserved
`X-Agent-Id` is refused with a typed `400` on every HTTP route. It carries
**no decision**: which row, namespace or owner a call may touch is the
handler's object predicate, and every read/list funnel applies the ONE
predicate `visibility::is_readable_on_query`. The boundary is proven by a
positive inventory — `tests/authority_boundary_structural_3549.rs` over every
table entry and every route registration, with
`tests/authority_boundary_3549_allowlist.txt` as the frozen exemption spec.
Federation (`/api/v1/sync/*`) stays its own boundary (`receive_auth` /
`signing_check`), authenticated by the peer key, not by this resolver.

**Ruling on #3125 (recorded verbatim for this issue).** The Standard-posture
default is stated explicitly: the effective permissions mode with no
`[permissions]` configuration is **`enforce`** (`resolve_v07_default_mode`),
and with **no rule matched the default decision is `Allow`**
(`mode_default_for`) — a fresh install denies nothing by design, because rules
opt in to deny. Ungoverned namespaces stay allow-on-silence (a
cutline-protected contract, `tests/ship_gate_governance_inheritance.rs`);
a blanket refusal would refuse every write on every fresh install. The
fail-closed posture is **posture-gated, not blanket**: the certified
enterprise-federation profile MUST set
`AI_MEMORY_PERMISSIONS_REQUIRE_GOVERNED_NAMESPACE=1` so a write into a
namespace whose governance chain resolves no policy is refused on the tier
that claims governance (3×7 adversarial panel, 2026-08-30, unanimous; the
default flip is deferred to a major boundary behind a first-run governance
bootstrap).

**Ruling on F13 — stdio is a single trust domain (standard §0.1).** On
`ai-memory mcp` the caller IS the launcher: the principal is the launcher's
`AI_MEMORY_AGENT_ID` (`Binding::Env`) or, when unset, the durable host-scoped
stamp with trust-all reads (`Binding::LocalOperator`). Any process with a
shell can set that variable, so every MCP caller-owns gate on stdio is
**defence in depth**, and the T7 principal matrix (unenrolled / revoked / old
key) is satisfiable **only over HTTP with per-agent api keys**
(`Binding::ApiKey`, #2044) or under an orchestrator that provably controls
child environments. stdio is certified as ONE trust domain; multi-principal
deployments serve MCP clients through the HTTP daemon.

## MCP transport is stdio-only (#3829)

**The provable claim is a property of our code.** The `ai-memory mcp` server's
code owns **stdin/stdout** and nothing else: a length-capped `read_until(b'\n')`
loop on stdin, JSON-RPC frames out on stdout, diagnostics on stderr
(`src/mcp/mod.rs::run_mcp_server`). It **binds no server socket** — no
`TcpListener` / `UnixListener`, no `axum::serve` / `hyper::server` — and
**constructs no network client for its own transport**. That, and only that, is
what this section certifies, and it is proven STATICALLY by
`scripts/check-mcp-transport-isolation.py` (with a planted-violation
`--self-test`, rule m) over `src/mcp/**` production code. Because MCP's code
serves nothing over a socket, MCP-stdio is **out of the TLS /
encryption-in-transit standard** that governs the HTTP daemon (§"v1.0.0
secure-default changes" above) as a matter of what the binary DOES — there is no
socket in the code for a transport cipher to apply to. A postgres-backed MCP
client is served **through the HTTP daemon** (`--store-url` is wired on
`serve`/`curator`, not on `ai-memory mcp` — #1675), where the TLS posture lives.
It composes with the F13 ruling above: stdio is one trust domain.

**What this does NOT certify: the deployment.** "No network-served surface" is a
claim about the CODE, not about the running deployment, and the two can differ.
The stdio loop reads fd 0, which the process is GIVEN, not something it opens, so
what fd 0 actually is depends on how the operator wired it and the code cannot
certify that. Two distinct exposures follow, and only the first is in reach of
any fd inspection:

- **A socket handed DIRECTLY as fd 0** (systemd `StandardInput=socket` with a
  real socket; `socat …-LISTEN,nofork,EXEC` dup'ing the raw TCP socket onto
  fd 0). Here fd 0 IS the network socket and the stdio loop would serve JSON-RPC
  over it. This is observable, and `run_mcp_server` refuses it at init (the
  guard below).
- **A RELAY fronting a genuine local stdio channel** (`ssh host ai-memory mcp`;
  `socat TCP-LISTEN,fork,EXEC:"ai-memory mcp"`, which terminates the TCP itself
  and bridges it to the child). Here the protocol bytes cross the network but
  fd 0 is a real pipe, char device, or `AF_UNIX` socketpair. **No fd-0 check can
  detect this, and it is not meant to** — ssh-relayed MCP is a legitimate,
  intended deployment whose transport security is the relay's (ssh's TLS), not
  MCP's. This is out of the guard's reach BY CONSTRUCTION, not by omission (see
  "the relay limit" below).

**The runtime guard (defence-in-depth against the direct case).**
`run_mcp_server` inspects fd 0 at init
(`src/mcp/stdio_guard.rs::enforce_stdin_is_inherited_channel`) and requires
POSITIVE evidence of a safe inherited channel: it proceeds only when fd 0
`fstat`s as a pipe, a character device (tty / `/dev/null`), or a regular file,
and **refuses to start** on everything else — a listening socket (any family), a
non-`AF_UNIX` socket (`AF_INET`/`AF_INET6`, `AF_VSOCK`, or any other family), a
socket whose family cannot be read, a socket that can prove not-listening
through NEITHER channel (getsockopt SO_ACCEPTCONN unanswered AND no connected
peer from getpeername — a listener has no peer, so a connected peer is positive
evidence of not-listening; that second channel is what keeps a legitimate
`socketpair` starting on macOS, where SO_ACCEPTCONN is not readable for it),
an **uninspectable fd** (fstat denied by a
seccomp/LSM filter, distinct from a genuinely-closed EBADF), or an unexpected fd
type. Fail-CLOSED is deliberate: a guard that refuses only on positive evidence
of DANGER has a security property equal to the availability of its evidence
channel, and suppressing that channel is cheaper than forging it, so the
permitted set is only what the guard can positively reason about (#3829
amendment 2). The one non-refusing socket case is a positively-`AF_UNIX`
connected socket, which is **warned, not refused**: a `socketpair` stdio channel
is one inherited peer, and an accepted UDS connection is the Unix-domain-socket
case whose control is peer-cred + socket mode (the `wake_hub` model), decided by
the encryption lane in #3827 — that boundary is left to the UDS ruling.

**The relay limit, stated so it is not mistaken for an oversight.** Detecting
that fd 0 is a socket is not detecting that the socket is a network relay, and
the second is impossible AT THE FD LAYER. The default `socat …,fork,EXEC` child
transport is an `AF_UNIX` socketpair (pipes/pty are opt-in), so the guard DOES
see a socket there and warns — but it cannot distinguish that relay socketpair
from a legitimate local socketpair-stdio: `getpeername` is unnamed/autobind on
both, and `SO_PEERCRED` returns the parent's pid on both. A guard cannot refuse
on a property it cannot observe, and refusing every `AF_UNIX` socket would break
legitimate socketpair-stdio. For ssh and `socat …,pipes`/`,pty`, fd 0 is a
genuine pipe or char device and the guard sees an ordinary inherited channel. So
across every relay wiring the guard cannot establish "not network-served" as a
deployment property — which is why this section scopes its claim to the code,
and why a relay's transport is the relay's responsibility.

**Every outbound client the MCP PROCESS can construct, and why none changes the
code claim.** "MCP binds no server socket" is unqualified. "MCP makes no
outbound connection" is NOT, and was previously stated as a single exception —
which was false by omission (#4169). The `ai-memory mcp` process can construct
four kinds of outbound connection; none of them is MCP's *serving* transport, so
the stdio-only claim above is unaffected, but an operator sizing the process's
egress needs all four — and note the last is NOT governed by the inference-egress
knob that governs the two before it:

| Outbound client | Built at | Gate |
|---|---|---|
| **Federation forward** — an MCP-stdio `memory_store` joining the HTTP daemon's federation fanout (#881/#318) | `src/mcp/tools/store/transport.rs` (a blocking `reqwest` client, 15 s timeout) | A client **to the HTTP daemon**, whose own TLS, mTLS and plaintext-peer refusals (#2448/#2477) cover that hop. The one file on the static gate's client allowlist. |
| **Chat / completion LLM** — query expansion, auto-tagging, contradiction detection | `crate::reload::resolve_and_build_mcp_llm`, called at MCP init in [`run_mcp_server`](crates/ai-memory-mcp/src/server.rs) and again on a live `config.toml` `[llm]` hot-swap in the same function | `AI_MEMORY_INFERENCE_EGRESS` (`src/egress.rs`): `loopback-only` / `internal-only` / `deny` refuse the target, and **on refusal the client is not constructed** — enforcement is the absence of the egress path. `internal-only` additionally pins the boot-resolved addresses. |
| **API embedder** — semantic-tier recall vectors | [`Embedder::from_resolved_pinned`](src/embeddings.rs) at MCP init in [`run_mcp_server`](crates/ai-memory-mcp/src/server.rs), only when the resolved embed lane egresses ([`embed_lane_egresses`](src/config.rs)) | Same `AI_MEMORY_INFERENCE_EGRESS` gate. A refused or failed build degrades recall to keyword (#1593); it does not silently route through the chat client. The LOCAL in-process candle embedder sends no *inference* request and is not gated by this knob — but it is not network-free either: see the model-weight row below. |
| **Model-weight fetch** — HuggingFace Hub HTTPS download of the local MiniLM embedder's and the neural cross-encoder's weights, on a COLD cache | MiniLM: [`Embedder::new_local`](src/embeddings.rs) → [`download_via_hf_hub`](src/embeddings.rs) (three `repo.get` calls for `config.json` / `tokenizer.json` / `model.safetensors` from `sentence-transformers/all-MiniLM-L6-v2`, [`MINILM_MODEL_ID`](src/embeddings.rs)). Cross-encoder: [`CrossEncoder::new_neural()`](src/reranker.rs) at MCP init in [`run_mcp_server`](crates/ai-memory-mcp/src/server.rs) → [`resolve_cross_encoder_files`](src/reranker.rs) (the same three files from `cross-encoder/ms-marco-MiniLM-L-6-v2`, [`CROSS_ENCODER_MODEL_ID`](src/reranker.rs)) | **NOT `AI_MEMORY_INFERENCE_EGRESS`** — this lane is governed by `AI_MEMORY_EMBED_OFFLINE` / `HF_HUB_OFFLINE` (either truthy; [`Embedder::remote_fetch_disabled`](src/embeddings.rs), shared by both loaders since #2086). Truthy ⇒ no network: both resolve only from the pre-staged HF cache and fail to the keyword / lexical path. Otherwise a cold cache fetches ~80-90 MB per model, bounded by `HF_DOWNLOAD_TIMEOUT`. A WARM cache makes the lane silent; it is not disabled. Indirect: the cross-encoder is built only when an embedder exists ([`should_build_cross_encoder`](src/reranker.rs)), so an egress-refused API-embedder deployment skips its download as a side effect — not because this knob was consulted. |

Every row but the first is built **outside** `src/mcp/**` — the two inference
clients in `src/reload.rs` / `src/embeddings.rs`, the weight fetches in
`src/embeddings.rs` / `src/reranker.rs` — so the static gate does not and cannot
see them; see "Pinned, with its scope stated" below for that scope boundary. The
wake-hub UDS client (`src/wake_client/`) is **not** one of
these: it is reached only from `src/cli/wake_listen.rs`, i.e. the
`ai-memory wake-listen` subcommand and `ai-memory inbox --wait`
([`cmd_inbox_waiting`](src/cli/commands/inbox.rs)) — separate processes from `ai-memory mcp`
— and it is a same-host Unix socket, not a network client. MCP's code still
serves nothing over a socket.

**Pinned, with its scope stated.** `scripts/check-mcp-transport-isolation.py`
refuses any server-socket construction anywhere under `src/mcp/**` and any
network-client construction outside the single allowlisted forward file above,
over production code, with a `--self-test` that plants a `TcpListener::bind` and
an out-of-allowlist `reqwest` client and proves the gate reds on each — a gate
that cannot fail would pin nothing.

What the gate does **not** see, stated so it is not mistaken for coverage
(#4168): it walks `src/mcp/**` only, and inside that tree it skips files whose
name contains `test` and every line at or below the first `#[cfg(test)]` module
(#4145). So it pins **construction sites under `src/mcp/**`**, not *reachability
from `run_mcp_server`*: a network client constructed in a helper elsewhere in the
tree and called from the MCP process is invisible to it — which is exactly the
shape of every row but the first in the table above: the two inference clients
built in `src/reload.rs` / `src/embeddings.rs`, and the weight fetches in
`src/embeddings.rs` / `src/reranker.rs`. That is a real gap in the gate, not in
the certified claim: the claim this section makes is that **MCP binds no server
socket and constructs no network client for its own serving transport**, and the
inference, weight-fetch and forward clients are none of those. Widening the gate
to every module reachable from `run_mcp_server` (a codegraph callee walk) is
tracked on [#4399](https://github.com/alphaonedev/ai-memory-mcp/issues/4399);
until it lands, the enumeration above — not the gate — is what keeps the
outbound-connection list honest, and a new outbound client built outside
`src/mcp/**` must be added to it by hand.

The runtime guard is pinned separately by
`src/mcp/stdio_guard.rs::classify_fd`'s unit tests, which assert that a listening
socket, an `AF_INET`/`AF_INET6` socket, a non-`AF_UNIX` family such as
`AF_VSOCK`, a socket whose family cannot be read, a socket whose listening state
cannot be read (getsockopt denied) AND that has no connected peer, and an
uninspectable fd are ALL refused, while an `AF_UNIX` socketpair is warned —
including the macOS shape where SO_ACCEPTCONN is unreadable and the connected
peer alone carries the evidence. Together the static gate and
the runtime guard cover the two ways a socket can reach MCP DIRECTLY —
constructed in the tree, or handed in as fd 0 — and neither covers the relay,
which is the limit stated above.

## Supply-chain SBOM (#1973, v1.0.0)

Starting at v1.0.0, every release artifact set on the [GitHub Releases page](https://github.com/alphaonedev/ai-memory-mcp/releases) ships a CycloneDX JSON Software Bill of Materials (`ai-memory.cdx.json`, generated by `cargo-cyclonedx` from `Cargo.lock`), enumerating every resolved dependency with its name, version, and package URL (SHA-256 present only for crates.io registry dependencies, since `Cargo.lock` carries no hash for git/path dependencies). **This is a dependency inventory, not a security guarantee** — it lists what is in the dependency graph and vouches for none of it; `cargo audit` against the RustSec advisory database remains the substrate's actual vulnerability-scanning gate, and both run independently in CI on every release.

## Webhook DNS pinning and proxies

Webhook dispatch connects directly over HTTPS and pins the addresses checked by
the SSRF guard. `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and their lowercase
equivalents are ignored: proxy-side DNS resolution would bypass that address pin.
Redirects are refused, and a private receiver CA requires explicit configuration
through `[subscriptions] ca_cert`.

## Cryptographic implementations

ai-memory uses:
- **Ed25519** for agent identity + signature verification (via the `ed25519-dalek` crate)
- **SHA-256** for payload hash chains (via the `sha2` crate)
- **TLS 1.3** for federation transport (rustls)
- **HMAC-SHA256** for subscription + approval API auth
- **ChaCha20-Poly1305** (AEAD) + **X25519**/**HKDF** for at-rest per-memory **content** encryption (#228, opt-in via `AI_MEMORY_ENCRYPT_AT_REST`; content-only — title/tags/metadata stay plaintext)
- **AES-256** (SQLCipher, PBKDF2-HMAC-SHA512) for whole-database at-rest encryption — a **separate, opt-in** primitive that requires a `--features sqlcipher` build; the stock sqlite-bundled binary ships no SQLCipher

Cryptographic protocol issues are HIGH severity at minimum. Implementation issues (timing leaks, side-channel, weak randomness) are also HIGH or CRITICAL severity.

## OSS commitment

Per [`ROADMAP.md`](ROADMAP.md) §15: ai-memory is Apache 2.0 forever. Security fixes ship under the same license; no commercial-only patches. AgenticMem's commercial offerings build on the OSS substrate but do not paywall security fixes.

---

Last updated: 2026-09-11 (#3549 caller-authority boundary + the #3125 / F13 rulings). Previous: 2026-08-16 (v1.0.0 federation secure-default flips #2448/#2477/#1801→#1954/#1936/#1947/#2447 documented; federation-is-plaintext (#1968 OPEN) posture note added; `asi-hard` 41-knob hardened profile cross-referenced; honest tamper-evidence-not-proof / rollback-estimable-not-attestable boundary added; SQLCipher whole-DB at-rest build-flag caveat added. 2026-07-11: v1.0.0 supply-chain CycloneDX SBOM, #1973).
