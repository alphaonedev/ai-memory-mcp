---
published: false
---

# A2A configuration

Every environment variable and `config.toml` key that changes how the agent-to-agent surfaces behave: identity, authentication, signing, approvals, webhooks and the wake plane. Each entry names the source line that reads it. Back to the [overview](index.md); the threat model is in [Security](security.md).

Truthy values, where a variable is a switch, are `1`, `true`, `yes` and `on` (case-insensitive) unless the entry says otherwise.

## Identity and keys

### `AI_MEMORY_AGENT_ID`

<!-- src: src/daemon_runtime.rs:321 -->
<!-- src: src/identity/mod.rs:198 -->

**Purpose**: The agent id the CLI and the MCP server act as. It backs the global `--agent-id` flag; the flag wins when both are given.

**Values**: An agent id that passes `validate_agent_id` (for example `ai:example-agent`).

**Default**: Unset or empty. The id then falls back to `ai:<mcp-client>@<host>` (MCP, from the client info), then `host:<hostname>`, then `anonymous:<id>`.

**Security**: The id is a claim. Over HTTP it becomes an identity only with a per-agent API key or an attested signature; see [Security](security.md).

### `AI_MEMORY_KEY_DIR`

<!-- src: src/identity/keypair.rs:174 -->

**Purpose**: The directory that holds the agent Ed25519 key files used by `ai-memory identity`, `ai-memory keys` and signed writes.

**Values**: A directory path. A set, non-empty value is used verbatim.

**Default**: Unset or empty means the platform configuration directory plus `ai-memory/keys/` (for example `~/.config/ai-memory/keys/` on Linux).

**Security**: Private key files are written mode 0600. Keep the directory on a disk only the agent's user can read; the `--key-dir` flag of each verb overrides this variable.

### `AI_MEMORY_AGENT_API_KEY_FILE`

<!-- src: src/agent_key_file.rs:50 -->

**Purpose**: Path of a file whose sole contents are a per-agent HTTP API key. `ai-memory agents bind-api-key` reads the token from it, and an `ai-memory mcp` process with `mcp_federation_forward_url` sends it as `X-API-Key` (with `AI_MEMORY_AGENT_ID` as `X-Agent-Id`) on every forwarded write.

**Values**: A path to a regular file, mode 0600.

**Default**: Unset. `--token-file` wins over this variable when both are given.

**Security**: The file channel exists so the token never appears on a command line (`/proc/<pid>/cmdline` is world-readable). A token passed with `--token` is refused.

### `AI_MEMORY_AGENT_API_KEY_FILE_ALLOW_LAX_PERMS`

<!-- src: src/agent_key_file.rs:61 -->
<!-- src: src/agent_key_file.rs:145 -->
<!-- src: src/security_profile.rs:559 -->

**Purpose**: An escape hatch for the permission check on the per-agent API key file. When it is truthy, `ai-memory agents bind-api-key` accepts a token file (named by `--token-file` or `AI_MEMORY_AGENT_API_KEY_FILE`) whose mode grants group or other access, and logs a warning that names the path and the mode. It relaxes only the group/other mode bits: the file must still be a regular file, owned by the current user or root, at most 4096 bytes and not empty.

**Values**: A switch. `1`, `true`, `yes` and `on` (case-insensitive, surrounding blanks ignored) open the hatch; any other value, or unset, leaves it closed.

**Default**: Unset. A key file with any group or other bit set is refused, and the error names `chmod 0600` as the fix.

**Security**: An open hatch lets another local user read the key file and act over HTTP as this agent, so never set it on a shared host, in a fleet or on any production deployment; fix the file mode instead. The MCP forwarder that sends the same file as `X-API-Key` never honours the hatch and always refuses a group- or world-readable file. Under the `asi-hard` security profile (`AI_MEMORY_SECURITY_PROFILE=asi-hard`) a truthy value refuses boot, and `ai-memory doctor` lists the hatch as below the hardened floor while it is set.

### `AI_MEMORY_AGENT_KEY_REFRESH_SECS`

<!-- src: src/handlers/identity_binding.rs:528 -->
<!-- src: src/handlers/identity_binding.rs:536 -->

**Purpose**: How often the HTTP daemon re-reads the enrolled per-agent API keys, so a key bound or revoked with `ai-memory agents bind-api-key` / `revoke-api-key` takes effect without a restart.

**Values**: Whole seconds. `0` disables the refresh loop (keys are read only at start).

**Default**: `15`.

**Security**: The interval is the upper bound on how long a revoked key keeps authenticating. Keep it short on a fleet.

### `AI_MEMORY_OPERATOR_PUBKEY`

<!-- src: src/governance/rules_store.rs:396 -->
<!-- src: src/governance/rules_store.rs:446 -->

**Purpose**: The operator's Ed25519 public key. It verifies signed governance rules and is always enrolled as an approver for signed pending approvals.

**Values**: A 32-byte Ed25519 public key, base64 (url-safe without padding, or standard).

**Default**: Unset means the key is read from `operator.key.pub` or `operator.pub` in the key directory or its parent; with none found there is no operator key.

**Security**: Public material only. Never put the private half in this variable.

## Authentication and authorization

### `api_key`

<!-- src: src/config.rs:3301 -->

**Purpose**: The daemon-wide HTTP API key. When set, every request must carry it as `X-API-Key` or `Authorization: Bearer`, or present an enrolled per-agent key.

**Values**: A string, top level of `config.toml`.

**Default**: Unset (no daemon-wide key).

**Security**: The value is redacted from config dumps and zeroized on drop. Keep `config.toml` mode 0600. See `AI_MEMORY_REQUIRE_API_KEY` for when a missing key refuses start.

### `AI_MEMORY_REQUIRE_API_KEY`

<!-- src: src/daemon_runtime.rs:5819 -->
<!-- src: src/daemon_runtime.rs:5827 -->

**Purpose**: Makes `api_key` mandatory for `ai-memory serve`.

**Values**: Truthy refuses to start without `api_key` on any bind address, loopback included.

**Default**: Unset: a daemon without `api_key` refuses a non-loopback bind and starts with a warning on loopback.

**Security**: Set it on every shared host, where any local user could otherwise reach a keyless loopback daemon.

### `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY`

<!-- src: src/config.rs:5209 -->

**Purpose**: The HTTP principal-binding gate: how a presented per-agent API key binds the self-asserted `X-Agent-Id`, and whether identity-sensitive and admin routes require a key-derived or signature-attested principal.

**Values**: `off` (no binding; the header is trusted as sent, for a daemon behind a trusted identity-aware proxy), `advisory` or `enforce`. An unrecognised value is read as `advisory`.

**Default**: `advisory`: a presented per-agent key replaces a mismatching header with the key's agent (with a warning); a caller with only the shared key is warned about, not refused, on sensitive routes.

**Security**: Under `enforce` a key/header mismatch is a 403 and sensitive and admin routes refuse a merely claimed principal (`attested_identity_required`). Use `enforce` wherever agents do not trust each other.

### `AI_MEMORY_MTLS_AGENT_BINDING`

<!-- src: src/mtls_agent_binding.rs:50 -->

**Purpose**: Binds an mTLS client certificate to the agent id the request claims.

**Values**: `off`, `warn` or `enforce`. The mapped agent becomes the effective `X-Agent-Id`. Under `enforce` a different claim is refused with 403 `agent_id_certificate_mismatch`; under `warn` it is rewritten to the mapped agent. Both write a forensic audit row.

**Default**: Unset means `enforce` when `AI_MEMORY_MTLS_AGENT_BINDING_MAP` is set and `off` when it is not.

**Security**: An explicit `warn` or `enforce` without a map refuses boot. The certificate also wins over a per-agent API key for a different agent, and a certificate missing from the map cannot claim an agent id the map binds.

### `AI_MEMORY_MTLS_AGENT_BINDING_MAP`

<!-- src: src/mtls_agent_binding.rs:52 -->

**Purpose**: The certificate-to-agent map read by `AI_MEMORY_MTLS_AGENT_BINDING`.

**Values**: A file path. One line per binding: `<sha256-hex> <agent-id>`, the SHA-256 of the client certificate (DER) and the agent id it may claim.

**Default**: Unset: no map, and the binding is off unless set explicitly.

**Security**: Boot is refused for a map on a listener that does not request client certificates, an empty map, a duplicate fingerprint, a malformed line, a reserved or invalid agent id, or a fingerprint the allowlist cannot admit. The certificate's own subject names are never read. Keep the file writable only by the operator.

### `AI_MEMORY_ADMIN_AGENT_IDS`

<!-- src: src/daemon_runtime.rs:3510 -->
<!-- src: src/daemon_runtime.rs:3511 -->

**Purpose**: The agent ids allowed to call admin-class endpoints, such as minting a per-agent API key.

**Values**: A comma-separated list of agent ids. Each entry must pass `validate_agent_id`; an invalid entry, including `*`, is dropped with a warning.

**Default**: Unset or empty means `admin.agent_ids` from `config.toml` is used.

**Security**: When non-empty it wins over the config key. An empty resulting list closes every admin-class endpoint (403). Admin checks run after API-key authentication.

### `admin.agent_ids`

<!-- src: src/config.rs:3804 -->
<!-- src: src/config.rs:3819 -->

**Purpose**: The `[admin]` table's list of agent ids allowed to call admin-class endpoints.

**Values**: An array of agent ids, for example `agent_ids = ["ai:example-admin"]`.

**Default**: Empty: no agent is an admin.

**Security**: Overridden by a non-empty `AI_MEMORY_ADMIN_AGENT_IDS`. Grant it to as few ids as possible; an admin can mint keys for other agents.

### `AI_MEMORY_PUBLIC_URL`

<!-- src: src/a2a.rs:711 -->

**Purpose**: The public base URL the daemon advertises in its agent card.

**Values**: An `http` or `https` authority with an optional port (1-65535), at most 255 bytes, with no path, user info, query or fragment.

**Default**: Unset or invalid means the bind address.

**Security**: The `Host` and `X-Forwarded-Proto` request headers are never consulted, so a caller cannot make the card advertise another origin.

## Signing and attestation

### `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`

<!-- src: src/identity/attest.rs:261 -->
<!-- src: src/identity/attest.rs:526 -->

**Purpose**: Whether a write must carry a valid agent signature over its content.

**Values**: Truthy requires attestation on every write surface (HTTP, MCP, CLI). `0` or `false` makes every surface permissive.

**Default**: Unset or any other value: HTTP direct writes require attestation, MCP and CLI writes are permissive. The hardened security profile sets `1`.

**Security**: A presented signature that does not verify is always refused, whatever the setting. The refusal names `ai-memory store --sign` and `ai-memory agents bind-key` as the remedy.

### `AI_MEMORY_REQUIRE_WHY_TRACE`

<!-- src: src/storage/mod.rs:351 -->

**Purpose**: Requires a non-empty `metadata.why_trace` on writes, so every stored memory records why it was written.

**Values**: Truthy enables the check.

**Default**: Off.

**Security**: An audit control, not an access control: it does not authenticate the writer.

### `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG`

<!-- src: src/federation/receive_auth.rs:356 -->

**Purpose**: Whether a federated checkpoint resolution must carry a valid signature.

**Values**: `0`, `false`, `no` or `off` opts out; any other value requires the signature.

**Default**: Required (fail closed).

**Security**: A signature that is present and does not verify is always rejected, even when opted out.

### `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG`

<!-- src: src/federation/receive_auth.rs:537 -->

**Purpose**: Whether a relayed federation signal must be signed by the sending agent's locally enrolled key.

**Values**: `0`, `false`, `no` or `off` opts out; any other value requires the signature.

**Default**: Required.

**Security**: The key on the wire (`sender_pubkey`) is not trusted; the signature is checked against the key enrolled locally for `from_agent`. An unverifiable signal is skipped, a forged one is rejected.

## Approvals

### `AI_MEMORY_APPROVER_PUBKEYS`

<!-- src: src/approvals.rs:588 -->

**Purpose**: Ed25519 public keys enrolled as approvers for signed pending approvals (`ai-memory pending approve --approval`), in addition to the operator key.

**Values**: A comma-separated list of base64 keys (standard or url-safe without padding).

**Default**: Unset: only the operator key (`AI_MEMORY_OPERATOR_PUBKEY`) is enrolled.

**Security**: An entry that does not decode is ignored with a warning; duplicates count once. Public material only.

### `AI_MEMORY_APPROVAL_THRESHOLD`

<!-- src: src/approvals.rs:593 -->
<!-- src: src/approvals.rs:777 -->

**Purpose**: The m in the m-of-n signed approval quorum: how many distinct enrolled approvers must sign before a governance-escalated pending action can be approved.

**Values**: A positive integer. A value below 1 is raised to 1; an unparseable value means 1.

**Default**: `1`.

**Security**: Only distinct, valid, enrolled signers count. Raise it so no single key can approve an escalated action.

### `hooks.subscription.hmac_secret`

<!-- src: src/config.rs:5852 -->

**Purpose**: The server-wide HMAC secret for webhook deliveries and the key source for the approval-endpoint HMAC (the key is the SHA-256 of this secret).

**Values**: A hex string, for example the output of `openssl rand -hex 32`, set in `config.toml` (not on a command line). A value that is not hex is used as raw bytes with a warning.

**Default**: Unset: deliveries are signed only with each subscription's own secret, and the HMAC-signed approval routes, such as [`POST /api/v1/approvals/{pending_id}`](http-routes.md), refuse every request (401).

**Security**: Never serialized back out and zeroized on drop, but stored as plaintext in `config.toml`: keep that file mode 0600.

## Webhooks

### `subscriptions.allow_loopback_webhooks`

<!-- src: src/config.rs:5946 -->

**Purpose**: Whether a subscription may name a loopback webhook URL.

**Values**: `true` or `false`.

**Default**: `false`: loopback webhook URLs are rejected.

**Security**: Loopback targets let a subscriber reach services bound to the daemon host. Enable only on a single-user development host. `AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS` overrides it.

### `AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS`

<!-- src: src/config.rs:6089 -->

**Purpose**: Environment override of `subscriptions.allow_loopback_webhooks`.

**Values**: Truthy allows loopback webhook URLs.

**Default**: Unset: the config key decides.

**Security**: Same exposure as the config key; never set it on a shared host.

### `subscriptions.ca_cert`

<!-- src: src/config.rs:5953 -->

**Purpose**: A PEM CA certificate trusted for webhook TLS, in addition to the public roots, for receivers that use a private CA.

**Values**: A file path to a PEM certificate.

**Default**: Unset: public roots only.

**Security**: Plaintext (`http://`) webhooks are refused everywhere. A file that cannot be read or parsed refuses boot.

### `AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY`

<!-- src: src/subscriptions.rs:662 -->

**Purpose**: How many webhook deliveries one process runs at once.

**Values**: An integer from 1 to 4096. A value outside that range logs a warning and uses the default.

**Default**: `32`.

**Security**: A per-process bound; it caps the outbound load a burst of events can cause.

## Wake plane

The wake hub (`ai-memory wake-hub`) is configured in the `[wake_hub]` table of `config.toml`, which rejects unknown keys. `ai-memory wake-hub --posture` prints the effective values.

### `wake_hub.socket`

<!-- src: src/config.rs:5991 -->

**Purpose**: The Unix socket the wake hub listens on and `ai-memory wake-listen` connects to.

**Values**: A socket path.

**Default**: Unset means the platform runtime directory, else `~/.ai-memory/wake-hub.sock`.

**Security**: The parent directory is created mode 0700 and the socket is forced to 0600.

### `wake_hub.hub_id`

<!-- src: src/config.rs:5995 -->

**Purpose**: The hub's identity string, reported to listeners as `AI_MEMORY_WAKE_HUB_ID`.

**Values**: A string.

**Default**: `ai-memory-wake-hub`.

**Security**: It is bound into the handshake transcript, so a listener cannot be replayed into another hub's session.

### `wake_hub.max_connections`

<!-- src: src/config.rs:5998 -->

**Purpose**: The most listener connections the hub accepts.

**Values**: A positive integer.

**Default**: `256`, lowered to fit the process file-descriptor limit.

**Security**: Bounds descriptor use so connecting clients cannot exhaust the process.

### `wake_hub.queue_bytes`

<!-- src: src/config.rs:6002 -->

**Purpose**: The outbound byte ceiling for each recipient.

**Values**: Bytes.

**Default**: 64 KiB.

**Security**: This is the bound that caps memory per listener (a frame count alone would not), so a slow listener cannot make the hub buffer without bound.

### `wake_hub.global_egress_bytes`

<!-- src: src/config.rs:6005 -->

**Purpose**: The total outbound bytes queued across all recipients.

**Values**: Bytes.

**Default**: 32 MiB.

**Security**: Caps the hub's memory for queued wakes.

### `wake_hub.rate_per_sec`

<!-- src: src/config.rs:6008 -->

**Purpose**: The sustained rate of authenticated frames one connection may send.

**Values**: Frames per second, per connection.

**Default**: `500`.

**Security**: Limits wake floods from one connection.

### `wake_hub.rate_burst`

<!-- src: src/config.rs:6012 -->

**Purpose**: The burst allowance on top of `wake_hub.rate_per_sec`.

**Values**: A token count.

**Default**: `2000`.

**Security**: Fan-out is charged to the sender (one plus the number of recipients), so a broadcast costs what it delivers.

### `wake_hub.pending_max_agents`

<!-- src: src/config.rs:6015 -->

**Purpose**: How many offline agents the hub keeps coalesced pending wakes for.

**Values**: A positive integer.

**Default**: `1024`.

**Security**: Bounds the memory spent on agents that are not connected.

### `wake_hub.pending_max_ids`

<!-- src: src/config.rs:6019 -->

**Purpose**: How many pending wake ids the hub keeps for one offline agent.

**Values**: A positive integer.

**Default**: `64`; past it the agent gets a `lagged` marker and catches up from its inbox.

**Security**: Bounds per-agent memory; the inbox stays the durable record.

### `wake_hub.sink_socket`

<!-- src: src/config.rs:6033 -->

**Purpose**: The hub socket that `ai-memory serve` forwards wakes to, so `memory_notify` pushes a wake instead of leaving the recipient to poll. Distinct from `wake_hub.socket`, where a hub listens.

**Values**: A socket path.

**Default**: Unset: no forwarder is started; joining a wake plane is an explicit operator choice.

**Security**: The daemon also needs its enrolled signing key and, at the hub, an allowlist row binding `wake-hub-producer` to that key; without either the forwarder refuses to start and names what is missing.

### `wake_hub.allowlist`

<!-- src: src/config.rs:6043 -->

**Purpose**: The derived allowlist cache: the agents permitted to join the hub, with their enrolled public keys.

**Values**: A file path, mode 0600, holding public material only, refreshed out of band from ai-memory.

**Default**: Unset: no agent is admitted.

**Security**: The 0600 mode is enforced. Check the effective list with `ai-memory wake-hub --posture`.

## Wake hook environment

`ai-memory wake-listen --exec <command>` runs the command once per wake with these variables set. They carry metadata only, never the message body; read the body from the inbox with the row id and check it against the digest.

### `AI_MEMORY_WAKE_REASON`

<!-- src: src/cli/wake_listen.rs:352 -->

**Purpose**: Why the hook ran.

**Values**: `welcome`, `lagged`, `wake`, `gap` or `backstop`.

**Default**: Always set.

**Security**: Set by the listener, not by the sender.

### `AI_MEMORY_WAKE_AGENT_ID`

<!-- src: src/cli/wake_listen.rs:353 -->

**Purpose**: The listening agent's id.

**Values**: An agent id.

**Default**: Always set.

**Security**: Set by the listener from its own resolved identity.

### `AI_MEMORY_WAKE_HUB_ID`

<!-- src: src/cli/wake_listen.rs:354 -->

**Purpose**: The hub this listener session joined (`wake_hub.hub_id`).

**Values**: A string.

**Default**: Always set.

**Security**: Set by the listener from the authenticated handshake.

### `AI_MEMORY_WAKE_INBOX_ROW_ID`

<!-- src: src/cli/wake_listen.rs:356 -->

**Purpose**: The inbox row the wake names.

**Values**: A memory id.

**Default**: Empty when the wake names no row.

**Security**: Wire-sourced: pass it to `ai-memory inbox` or the API as data, never through a shell unquoted.

### `AI_MEMORY_WAKE_NAMESPACE`

<!-- src: src/cli/wake_listen.rs:360 -->

**Purpose**: The namespace the row landed in.

**Values**: A namespace name.

**Default**: Empty when the wake names no row.

**Security**: Wire-sourced; treat it as untrusted text.

### `AI_MEMORY_WAKE_SENDER`

<!-- src: src/cli/wake_listen.rs:364 -->

**Purpose**: The agent that wrote the row.

**Values**: An agent id.

**Default**: Empty when the wake names no row.

**Security**: Wire-sourced; confirm the sender from the stored row, not from this value.

### `AI_MEMORY_WAKE_DIGEST`

<!-- src: src/cli/wake_listen.rs:368 -->

**Purpose**: The SHA-256 of the message body, so the hook can verify what it reads.

**Values**: Lowercase hex.

**Default**: Empty when the wake names no row.

**Security**: It is the digest, never the body; compare it with the SHA-256 of the body read from the inbox.

### `AI_MEMORY_WAKE_SEQ`

<!-- src: src/cli/wake_listen.rs:372 -->

**Purpose**: The producer's wake watermark when the wake was minted.

**Values**: A non-negative integer.

**Default**: `0` when the wake names no row.

**Security**: Ordering metadata only.

### `AI_MEMORY_WAKE_MISSED`

<!-- src: src/cli/wake_listen.rs:375 -->

**Purpose**: How many wakes this listener did not see.

**Values**: A non-negative integer, clamped to 65,536.

**Default**: `0`.

**Security**: Not a count across a producer restart or eviction (the watermark rebases); rely only on a value above zero (reason `gap`) and catch up from the inbox.

### `AI_MEMORY_WAKE_PENDING`

<!-- src: src/cli/wake_listen.rs:376 -->

**Purpose**: How many wakes the hub coalesced while the listener was offline.

**Values**: A non-negative integer.

**Default**: `0`.

**Security**: Metadata only.

### `AI_MEMORY_WAKE_INBOX_COUNT`

<!-- src: src/cli/wake_listen.rs:377 -->

**Purpose**: How many messages the listener's catch-up inbox read returned.

**Values**: A non-negative integer.

**Default**: `0`.

**Security**: Metadata only.
