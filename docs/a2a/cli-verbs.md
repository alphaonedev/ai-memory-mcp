---
published: false
---

# A2A CLI verbs reference

Every command-line verb of the agent-to-agent family. Global flags such as `--db`, `--agent-id` and `--json` are described in the main CLI reference. See [MCP tools](mcp-tools.md), [HTTP routes](http-routes.md) and [Security](security.md).

### `ai-memory notify`

<!-- src: src/cli/commands/notify.rs:29 -->

**Purpose**: Send a message to another agent. CLI form of `memory_notify`. This is the sender to use from scripts; it replaces hand-built HTTP calls.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--target-agent-id` | string | yes | Recipient. |
| `--title` | string | yes | Subject, at most 200 characters. |
| `--payload` | string | yes | Message body. |
| `--priority` | integer | no | 1 to 10, default 5. |
| `--tier` | string | no | `short`, `mid` or `long`. |
| `--why-trace` | string | conditional | Required when `AI_MEMORY_REQUIRE_WHY_TRACE=1`. |
| `--idempotency-key` | string | no | A repeat returns the first delivery. |
| `--json` | flag | no | Print the structured result. |


**Request**

```bash
ai-memory --agent-id ai:agent-a notify --target-agent-id ai:agent-b --title "build finished" --payload "branch green" --json
```


**Response**

```text
With --json: the same fields as memory_notify (id, from, to, namespace, tier, delivered_at, title, dedup_hit).
```


**Errors**

Exit non-zero with the error text on a missing field, `QUOTA_EXCEEDED`, an invalid key or tier.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory inbox`

<!-- src: src/cli/commands/inbox.rs:20 -->

**Purpose**: List the caller's messages. CLI form of `memory_inbox`, with an optional wait for new mail.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | no | Must match the caller (#3433). |
| `--unread-only` | flag | no | Accepted; narrows nothing (#3730). |
| `--limit` | integer | no | Default 50, cap 500. |
| `--json` | flag | no | Print the structured result. |
| `--wait` | flag | no | Block until a wake arrives from the wake hub, or the bounded backstop poll (at most 60 seconds) fires. |
| `--timeout` | seconds | no | Requires `--wait`. The read still happens when the timeout expires. |


**Request**

```bash
ai-memory --agent-id ai:agent-a inbox --limit 20 --json
ai-memory --agent-id ai:agent-a inbox --wait --timeout 30 --json
```


**Response**

```text
With --json: the same fields as memory_inbox (agent_id, namespace, count, unread_count, unread_only, messages).
```


**Errors**

A different `--agent-id` than the caller is refused. `--timeout` without `--wait` is a usage error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory agents`

<!-- src: src/cli/agents.rs:27 -->

**Purpose**: Manage the agent roster and keys. A family of subcommands.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `list` | subcommand | - | List registered agents. |
| `register --agent-id --agent-type [--capabilities]` | subcommand | - | Register an agent. |
| `bind-key --agent-id --pubkey [--proof-file]` | subcommand | - | Bind an Ed25519 public key. |
| `bind-challenge` | subcommand | - | Request a bind challenge. |
| `revoke-subkey-cert --cert-id` | subcommand | - | Revoke a sub-key certificate. |
| `revoke-key` | subcommand | - | Revoke an agent key. |
| `bind-api-key --agent-id [--token-file] [--store-url]` | subcommand | - | Bind an API key. `--token` on the command line is REFUSED (#3781); read the token from a file with `--token-file` or from the file named by `AI_MEMORY_AGENT_API_KEY_FILE`. Stores a digest only and refuses re-binding to a different agent (#3535). The daemon picks it up within `AI_MEMORY_AGENT_KEY_REFRESH_SECS` (default 15). |
| `revoke-api-key` | subcommand | - | Revoke an agent's API keys. |
| `enroll-subkey-cert --file` | subcommand | - | Enroll a sub-key certificate. |
| `subkey-certs [--principal]` | subcommand | - | List sub-key certificates. |


**Request**

```bash
ai-memory agents register --agent-id ai:agent-a --agent-type ai:example --capabilities coder
ai-memory agents list
ai-memory agents bind-api-key --agent-id ai:agent-a --token-file <path-to-token-file>
```


**Response**

```text
Each subcommand prints its result to standard output; `list` prints the roster.
```


**Errors**

Invalid ids or types are refused; `bind-api-key` refuses an argv token and a re-bind to another agent.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents list`

<!-- src: src/cli/agents.rs:35 -->

**Purpose**: List the registered agents. This is the default when `agents` is given no subcommand.

**Parameters**

None beyond the global flags.

**Request**

```bash
ai-memory agents list
```

**Response**

```text
<n> registered agents, one line per agent (id, type, capabilities); or `no registered agents`.
```

**Errors**

A database that cannot be opened is reported with its error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents register`

<!-- src: src/cli/agents.rs:37 -->

**Purpose**: Register an agent id in the roster so it can bind keys and receive messages.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | yes | The agent id to register. |
| `--agent-type` | string | yes | `human`, `system` or `ai:<name>`; any `ai:<name>` is accepted. |
| `--capabilities` | comma list | no | Capability tags. Default: empty. |

**Request**

```bash
ai-memory agents register --agent-id ai:agent-a --agent-type ai:example --capabilities coder
```

**Response**

```text
registered ai:agent-a (type=ai:example, capabilities=coder)
With --json: {"registered":true,"id":...,"agent_id":...,"agent_type":...,"capabilities":[...]}
```

**Errors**

An invalid agent id or agent type is refused with the validation error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents bind-key`

<!-- src: src/cli/agents.rs:63 -->

**Purpose**: Bind an Ed25519 public key to a registered agent, with proof that the caller holds the private key. Bound keys are kept in the append-only key history.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | yes | A registered agent id. |
| `--pubkey` | base64 | yes | The public key, base64 URL-safe without padding or standard. |
| `--proof-file` | path | no | A JSON proof `{nonce, expires_at, signature_b64}` from an offline signer (see `bind-challenge`). Without it the local private key is used. |

**Request**

```bash
ai-memory agents bind-key --agent-id ai:agent-a --pubkey <pubkey-b64>
```

**Response**

```text
bound pubkey for ai:agent-a
With --json: {"bound":true,"agent_id":...,"agent_pubkey":...}
```

**Errors**

Refused when the agent is not registered, when the local keypair is public-only (pass `--proof-file`), when the local private key does not match `--pubkey`, or when the proof does not verify. A different replacement key must go through `identity succeed`.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents bind-challenge`

<!-- src: src/cli/agents.rs:91 -->

**Purpose**: Issue a bind challenge for an offline signer: the nonce, its expiry and the exact transcript to sign for `bind-key --proof-file`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | yes | A registered agent id. |
| `--pubkey` | base64 | yes | The public key the proof will bind. |

**Request**

```bash
ai-memory agents bind-challenge --agent-id ai:agent-a --pubkey <pubkey-b64>
```

**Response**

```text
nonce:         <nonce>
expires_at:    <rfc3339>
transcript_b64: <base64 bytes to sign>
```

**Errors**

An invalid agent id or public key is refused with the validation error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents revoke-subkey-cert`

<!-- src: src/cli/agents.rs:105 -->

**Purpose**: Revoke an enrolled sub-key certificate. One-way and idempotent.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--cert-id` | string | yes | The `b3:` certificate id. |

**Request**

```bash
ai-memory agents revoke-subkey-cert --cert-id <b3-cert-id>
```

**Response**

```text
revoked subkey cert <id>
or: subkey cert <id> was already revoked or is not enrolled
With --json: {"revoked":bool,"cert_id":...}
```

**Errors**

A database error is reported; an unknown id is not an error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents revoke-key`

<!-- src: src/cli/agents.rs:115 -->

**Purpose**: Revoke the agent's bound public key. Idempotent. A later replacement must use lineage succession or guardian recovery.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | yes | an agent id (validated). |

**Request**

```bash
ai-memory agents revoke-key --agent-id ai:agent-a
```

**Response**

```text
revoked pubkey for ai:agent-a
With --json: {"revoked":true,"agent_id":...}
```

**Errors**

An invalid agent id is refused with the validation error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents bind-api-key`

<!-- src: src/cli/agents.rs:133 -->

**Purpose**: Bind an HTTP API key to an agent. The store keeps only `sha256(token)`; the daemon picks the binding up within its refresh window, with no restart.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | yes | an agent id (validated). |
| `--token-file` | path | no | A 0600 file holding the token. The flag wins over `AI_MEMORY_AGENT_API_KEY_FILE`, which names the same kind of file. |
| `--store-url` | URL | no | A remote store; needs a build with `--features sal`. |

**Request**

```bash
ai-memory agents bind-api-key --agent-id ai:agent-a --token-file <path-to-0600-token-file>
```

**Response**

```text
bound api-key for ai:agent-a (sha256=<digest>); live within the daemon's refresh window (#3418)
With --json: {"bound":true,"agent_id":...,"token_sha256":...}
```

**Errors**

`--token` on the command line is refused, because argv is world-readable. Refused with no token file, with an empty token, with a token whose digest is already bound to a different agent, and with `--store-url` on a build without the `sal` feature. Re-binding the same token to the same agent is a no-op success.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents revoke-api-key`

<!-- src: src/cli/agents.rs:178 -->

**Purpose**: Revoke every API key bound to an agent.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | yes | an agent id (validated). |
| `--store-url` | URL | no | A remote store; needs a build with `--features sal`. |

**Request**

```bash
ai-memory agents revoke-api-key --agent-id ai:agent-a
```

**Response**

```text
revoked <n> api-key binding(s) for ai:agent-a; live within the daemon's refresh window (#3418)
With --json: {"revoked":true,"agent_id":...,"bindings_removed":n}
```

**Errors**

An invalid agent id, or `--store-url` on a build without the `sal` feature, is refused.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents enroll-subkey-cert`

<!-- src: src/cli/agents.rs:210 -->

**Purpose**: Enroll a sub-key certificate, verified under the principal's bound root key.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--file` | path | yes | A JSON certificate `{principal, instance_key_id, model_version_ref, not_before, not_after, cert_signature}`. |

**Request**

```bash
ai-memory agents enroll-subkey-cert --file <cert.json>
```

**Response**

```text
enrolled sub-key cert <id> for <principal>
With --json: {"enrolled":true,"id":...,"principal":...}
```

**Errors**

`principal '<p>' has no bound root key` (run `agents bind-key` first); `cert verification failed: ...`; `cert file missing string field <k>`.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory agents subkey-certs`

<!-- src: src/cli/agents.rs:217 -->

**Purpose**: List enrolled sub-key certificates.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--principal` | string | no | Only this principal's certificates. |

**Request**

```bash
ai-memory agents subkey-certs --principal ai:agent-a
```

**Response**

```text
<n> sub-key certificate(s), one line each; or `no sub-key certificates`.
```

**Errors**

A database error is reported.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory pending`

<!-- src: src/cli/agents.rs:237 -->
<!-- src: src/cli/agents.rs:243 -->

**Purpose**: Review governance actions that wait for approval. CLI form of `memory_pending_list`, `memory_pending_approve` and `memory_pending_reject`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `list [--status] [--limit]` | subcommand | - | Limit defaults to 100. |
| `approve <id> [--approval PUBKEY_B64:SIG_B64 ...]` | subcommand | - | Approve; repeat `--approval` for an m-of-n quorum (R40). |
| `reject <id>` | subcommand | - | Reject. |


**Request**

```bash
ai-memory pending list --status pending
ai-memory pending approve <pending-id>
```


**Response**

```text
list prints the rows; approve and reject print the decision.
```


**Errors**

An unknown id, a self-approval or an unmet quorum is refused with the error text.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory pending list`

<!-- src: src/cli/agents.rs:245 -->

**Purpose**: List governance actions waiting for a decision.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--status` | string | no | Filter by status, for example `pending`. |
| `--limit` | integer | no | Maximum rows. Default 100. |

**Request**

```bash
ai-memory pending list --status pending
```

**Response**

```text
<n> pending action(s), one line each; or `no pending actions`.
```

**Errors**

A database error is reported.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory pending approve`

<!-- src: src/cli/agents.rs:252 -->

**Purpose**: Approve a pending action; when the quorum is met the action is executed.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | positional | yes | The pending action id. |
| `--approval` | PUBKEY_B64:SIG_B64 | no | Repeatable. Required for a governance-escalated action (m-of-n quorum); each signature signs the approval bytes of this id. |

**Request**

```bash
ai-memory pending approve <pending-id>
```

**Response**

```text
approved + executed: <id> (by <agent>)
or: approval recorded: <id> (<votes>/<quorum> consensus, not yet met)
or: signed approval recorded: <id> (<n>/<m> signers, quorum not yet met)
```

**Errors**

An unknown id is refused as not found; a missing, forged or unenrolled signature is refused; an approval the governance rules reject prints the reason and exits 1.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory pending reject`

<!-- src: src/cli/agents.rs:270 -->

**Purpose**: Reject a pending action.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | positional | yes | The pending action id. |

**Request**

```bash
ai-memory pending reject <pending-id>
```

**Response**

```text
rejected: <id> (by <agent>)
With --json: {"rejected":true,"id":...,"decided_by":...}
```

**Errors**

`pending action not found or already decided: <id>` (exit 1); a rejection the governance rules refuse is reported with the reason.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory identity`

<!-- src: src/cli/identity.rs:139 -->

**Purpose**: Manage an agent's local signing keys. The key directory is the global `--key-dir` flag or the key-directory environment variable (see [Configuration](configuration.md)); the Linux default is under `~/.config/ai-memory/keys/`. Each subcommand is described below.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `generate [--agent-id] [--force]` | subcommand | - | Create a keypair. |
| `import --agent-id --pub PATH [--priv PATH]` | subcommand | - | Import a keypair or a public key. |
| `list` | subcommand | - | List keys. |
| `export-pub` | subcommand | - | Print the public key. |
| `delegate [--store-url --agent-id --scope a2a-hub --hub-id --ttl-secs --out]` | subcommand | - | Write a delegation bundle (mode 0600, `a2a-hub/join/v1`, #3468) that lets an agent join the wake hub. |
| `hub-cache` | subcommand | - | Maintain the wake-hub allowlist cache. |
| `enroll-lineage, succeed` | subcommand | - | Key lineage and succession. |
| `register-recovery-key, recover-prepare, sign-recovery, recover` | subcommand | - | Recovery flow. |


**Request**

```bash
ai-memory identity generate --agent-id ai:agent-a
ai-memory identity export-pub --agent-id ai:agent-a
```


**Response**

```text
generate prints the new key's public identity; private key files are written with mode 0600 under the key directory.
```


**Errors**

`generate` refuses to overwrite an existing key without `--force`.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory identity hub-cache`

<!-- src: src/cli/identity_hub_cache.rs:12 -->
<!-- src: src/cli/identity.rs:156 -->

**Purpose**: Write the public wake-hub allowlist cache. The snapshot is complete: a principal left out is revoked.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--include-agent` | agent id | no | Repeatable. Principals to keep; none revokes everyone. |
| `--out` | path | yes | The cache file `wake-hub --allowlist` reads. Written atomically, mode 0600. |
| `--store-url` | URL | no | Store to read; the standard store URL channels take precedence. |
| `--daemon-producer` | flag | no | Also publish the `wake-hub-producer` row bound to this host's `daemon` public key. Omit it on the next refresh to revoke. |

**Request**

```bash
ai-memory identity hub-cache --include-agent ai:agent-a --out <allowlist.json>
```

**Response**

```text
Nothing on stdout; the audited snapshot is written to --out.
```

**Errors**

A reserved principal passed to `--include-agent` is refused, naming `--daemon-producer`; source, audit and write failures stop the run without publishing stale data.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). The file holds public keys only.

#### `ai-memory identity generate`

<!-- src: src/cli/identity.rs:160 -->

**Purpose**: Generate an Ed25519 keypair under the key directory (private 0600, public 0644).

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | no | The key's agent id. Default: the resolved agent id. |
| `--force` | flag | no | Overwrite an existing keypair (a rotation with no lineage record). |

**Request**

```bash
ai-memory identity generate --agent-id ai:agent-a
```

**Response**

```text
generated keypair for ai:agent-a
  key_dir = <dir>
  pub_b64 = <public key>
With --force over an existing key: rotated keypair for ..., plus archived_prior_pub = <path>
```

**Errors**

Refused when a keypair for the id exists and `--force` is not given.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). Private key files never leave the key directory and are never printed.

#### `ai-memory identity import`

<!-- src: src/cli/identity.rs:183 -->

**Purpose**: Import a keypair, or a public key alone, from raw 32-byte files.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | yes | The id to save the key under. |
| `--pub` | path | yes | A 32-byte raw Ed25519 public key. |
| `--priv` | path | no | A 32-byte raw Ed25519 private key; omit it to import a public-only key. |

**Request**

```bash
ai-memory identity import --agent-id ai:agent-b --pub <agent-b.pub>
```

**Response**

```text
imported keypair for ai:agent-b, with key_dir and pub_b64 lines. Importing the identical key again is a no-op.
```

**Errors**

Importing a different key over an existing one is refused: `refusing to overwrite existing keypair with a different key ... rotate via ai-memory identity succeed instead`.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). Private key files never leave the key directory and are never printed.

#### `ai-memory identity delegate`

<!-- src: src/cli/identity.rs:203 -->
<!-- src: src/cli/identity_delegate.rs:39 -->

**Purpose**: Mint a scoped `a2a-hub/join/v1` delegation: a short-lived certificate, signed by the agent's enrolled key, that lets one fresh key join one named wake hub as this agent and do nothing else.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--store-url` | URL | no | Identity store; the standard channels take precedence. |
| `--agent-id` | string | no | Default: the resolved agent id. |
| `--scope` | string | no | Only `a2a-hub` is minted. Default `a2a-hub`. |
| `--hub-id` | string | no | The hub the delegation is valid at. Default `ai-memory-wake-hub`. |
| `--ttl-secs` | integer | no | Lifetime in seconds, bounded by the delegation maximum. Default 3600. |
| `--out` | path | no | Bundle path. Default `<key-dir>/<agent-id>.a2a-hub.json`; always 0600. |

**Request**

```bash
ai-memory identity delegate --agent-id ai:agent-a --hub-id ai-memory-wake-hub
```

**Response**

```text
minted a2a-hub delegation
  agent:      <agent>
  hub:        <hub>
  scope:      a2a-hub
  valid:      <not_before> .. <not_after>
  bundle:     <path> (0600)
```

**Errors**

An unknown scope is refused; `local key does not match the current enrolled delegation issuer`; a bundle path that is not 0600 is refused before the private key is written.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). The bundle carries the delegated private key, never the enrolled one.

#### `ai-memory identity list`

<!-- src: src/cli/identity.rs:230 -->

**Purpose**: List every keypair in the key directory. Private keys are never loaded.

**Parameters**

None beyond the global flags.

**Request**

```bash
ai-memory identity list
```

**Response**

```text
<n> keypair(s) in <dir>, one line per id; or `no keypairs in <dir>`.
```

**Errors**

An unreadable key directory is reported.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory identity export-pub`

<!-- src: src/cli/identity.rs:235 -->

**Purpose**: Print an agent's public key as URL-safe base64 without padding.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | yes | The key's agent id. |

**Request**

```bash
ai-memory identity export-pub --agent-id ai:agent-a
```

**Response**

```text
<public key base64>
```

**Errors**

A missing key for the id is reported.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory identity enroll-lineage`

<!-- src: src/cli/identity.rs:246 -->

**Purpose**: Enroll an identity lineage: the epoch-0 self-signed genesis record anchored in the agent's current keypair, stored with its signed-event witness. The agent must be registered first.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | no | Default: the resolved agent id. |
| `--recovery-pubkey` | base64 | no | A recovery public key committed into the genesis record. |

**Request**

```bash
ai-memory identity enroll-lineage --agent-id ai:agent-a
```

**Response**

```text
enrolled identity lineage for ai:agent-a (epoch 0)
```

**Errors**

Refused when the agent is not registered or has no local keypair.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory identity succeed`

<!-- src: src/cli/identity.rs:261 -->

**Purpose**: Rotate the keypair with a signed succession: the retiring key signs the handoff before it is replaced, so the identity survives the rotation. Needs an enrolled lineage.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | no | Default: the resolved agent id. |

**Request**

```bash
ai-memory identity succeed --agent-id ai:agent-a
```

**Response**

```text
The new head key is printed with its key_dir, pub_b64 and the archived prior public key.
```

**Errors**

Refused when no lineage is enrolled.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). Private key files never leave the key directory and are never printed.

#### `ai-memory identity register-recovery-key`

<!-- src: src/cli/identity.rs:271 -->

**Purpose**: Register or replace the cold recovery public key by appending a self-succession record that carries the new commitment.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | no | Default: the resolved agent id. |
| `--recovery-pubkey` | base64 | yes | The recovery public key. |

**Request**

```bash
ai-memory identity register-recovery-key --recovery-pubkey <recovery-pub-b64>
```

**Response**

```text
The new head record is printed (head_pub_b64).
```

**Errors**

Refused when no lineage is enrolled or the key does not decode.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory identity recover-prepare`

<!-- src: src/cli/identity.rs:286 -->

**Purpose**: Phase 1 of the M-of-N recovery: mint the recovery record that hands a lost head to a fresh key, and print the challenge each guardian signs offline.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | no | The identity being recovered. |
| `--successor-pubkey` | base64 | yes | Public key of the fresh primary key. |
| `--from-seq` | integer | no | Also date a suspected compromise from this witness sequence. |
| `--recovery-pubkey` | base64 | no | Register a new recovery key on the fresh head. |

**Request**

```bash
ai-memory identity recover-prepare --agent-id ai:agent-a --successor-pubkey <new-pub-b64>
```

**Response**

```text
  not_before   = <rfc3339>
  challenge_b64 = <challenge>
```

**Errors**

Refused when no lineage is enrolled or a key does not decode. Pass `not_before` unchanged to `recover`.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory identity sign-recovery`

<!-- src: src/cli/identity.rs:308 -->

**Purpose**: Guardian side of the recovery: sign the challenge with this guardian's key. Needs no database.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | no | The guardian's own key label. Default: the resolved agent id. |
| `--challenge` | base64 | yes | The challenge from `recover-prepare`. |

**Request**

```bash
ai-memory identity sign-recovery --agent-id ai:guardian-a --challenge <challenge-b64>
```

**Response**

```text
  <guardian_pubkey_b64>:<signature_b64>
```

**Errors**

Refused when the guardian has no private key or the challenge does not decode.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). Private key files never leave the key directory and are never printed.

#### `ai-memory identity recover`

<!-- src: src/cli/identity.rs:333 -->

**Purpose**: Phase 2 of the recovery: verify the guardian quorum before any write, then install the fresh key and commit the lineage record, key history and attestation in one transaction.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | no | The identity being recovered. |
| `--successor-pubkey` | base64 | yes | The same key given to `recover-prepare`. |
| `--not-before` | RFC3339 | yes | The `not_before` value `recover-prepare` printed. |
| `--from-seq` | integer | no | The same value given to `recover-prepare`, if any. |
| `--recovery-pubkey` | base64 | no | The same value given to `recover-prepare`, if any. |
| `--successor-key-id` | string | no | Key label holding the fresh keypair; by default the key directory is searched for it. |
| `--verify-only` | flag | no | Always refused on recovery, with no change. |
| `--attestation` | PUBKEY_B64:SIG_B64 | yes | Repeatable, once per guardian; M distinct enrolled guardians are needed. |

**Request**

```bash
ai-memory identity recover --agent-id ai:agent-a --successor-pubkey <new-pub-b64> --not-before <rfc3339> --attestation <guardian-pub>:<sig> --attestation <guardian-pub>:<sig>
```

**Response**

```text
RECOVERED identity <id> to a fresh head via M-of-N guardian quorum (epoch <n>)
  head_pub_b64 = <new public key>
  archived_prior_pub = <path>
With --json: {"recovered":true,"agent_id":...,"epoch":n,...,"guardians_presented":m}
```

**Errors**

`no --attestation presented`; an unmet quorum, a forged or unenrolled guardian, `--verify-only`, or a missing fresh private key is refused before any database or anchor change.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). Private key files never leave the key directory and are never printed.

### `ai-memory keys`

<!-- src: src/cli/keys.rs:12 -->

**Purpose**: Initialise and maintain the host's signing key set.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `init [--host] [--dry-run] [--recovery-key-out FILE]` | subcommand | - | Create the key set. |
| `status` | subcommand | - | Show key status. |
| `recover --recovery-key FILE [--agent]` | subcommand | - | Recover with a recovery key file. |
| `prune [--dry-run] [--include-public-only] [--yes]` | subcommand | - | Remove stale keys. |
| `--key-dir, --store-url` | global | no | Key directory and remote store. |


**Request**

```bash
ai-memory keys init --dry-run
ai-memory keys status
```


**Response**

```text
status prints the state of the key set.
```


**Errors**

`prune` only previews unless `--yes` is given; each subcommand's refusals are listed below.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory keys init`

<!-- src: src/cli/keys.rs:31 -->

**Purpose**: Create every key role the deployment needs that is absent, repair a role whose private half survives, and refuse before any write when a private half is lost. Prints what to back up and what to distribute.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--host` | string | no | Bind host the local TLS certificate must cover. |
| `--dry-run` | flag | no | Print the plan without writing. |
| `--recovery-key-out` | path | no | Create the deployment recovery keypair; its private half goes to this 0600 file, to be moved off the node. |

**Request**

```bash
ai-memory keys init --dry-run
```

**Response**

```text
The plan per role, then the BACK UP and DISTRIBUTE lists; any role still missing is listed under STILL MISSING with the command that fixes it.
```

**Errors**

Refused, before any write, when a private half is lost or a recovery key is already enrolled and `--recovery-key-out` is given.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). Private key files never leave the key directory and are never printed.

#### `ai-memory keys status`

<!-- src: src/cli/keys.rs:48 -->

**Purpose**: Show the state of every key role for the resolved agent id, what is missing, and the command that fixes it. Writes nothing.

**Parameters**

None beyond the global flags.

**Request**

```bash
ai-memory keys status
```

**Response**

```text
One line per role with its state, and a `fix:` command for each missing role.
```

**Errors**

A key registry on PostgreSQL needs a build with `sal-postgres`.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

#### `ai-memory keys recover`

<!-- src: src/cli/keys.rs:52 -->

**Purpose**: Restore a lost at-rest key from its recovery escrow with the off-node recovery private file. Sealed rows are untouched and open again once the key is back.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--recovery-key` | path | yes | The recovery private file `keys init --recovery-key-out` wrote (0600). A file only, never argv. |
| `--agent` | string | no | The agent whose key to restore. Default: the resolved agent id. |

**Request**

```bash
ai-memory keys recover --recovery-key <recovery-private-file>
```

**Response**

```text
keys recover: restored <key path> from its escrow; the rows sealed under it open again
```

**Errors**

Refused when the file does not open the escrow or no escrow exists.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). Private key files never leave the key directory and are never printed.

#### `ai-memory keys prune`

<!-- src: src/cli/keys.rs:62 -->

**Purpose**: Preview orphan key files; nothing is deleted without `--yes`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--dry-run` | flag | no | List candidates only. Conflicts with `--yes`. |
| `--include-public-only` | flag | no | Also list enrolled public-only peer and guardian keys. |
| `--yes` | flag | no | Remove the selected unregistered key files. |

**Request**

```bash
ai-memory keys prune --dry-run
```

**Response**

```text
One line per candidate file; with `--yes`, one line per removed file.
```

**Errors**

`key registry database does not exist; refusing key pruning`; `--dry-run` with `--yes` is refused by the argument parser.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory watch`

<!-- src: src/cli/watch.rs:30 -->

**Purpose**: Opt-in, poll-based filesystem watcher for agent host transcripts. It feeds the recover pipeline so turns are captured even when an agent forgets to store them.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--once` | flag | no | Run one pass. Conflicts with `--daemon`. |
| `--daemon` | flag | no | Run until stopped. |
| `--interval-secs` | integer | no | Poll interval, clamped to the watcher's minimum and maximum. |
| `--host` | string | no | Repeatable: `claude-code`, `codex`, `gemini` or `file:<path>`. |
| `--namespace` | string | no | Target namespace. |
| `--limit` | integer | no | Maximum items per pass. |
| `--dry-run` | flag | no | Write nothing. |
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory watch --once --host claude-code --dry-run
```


**Response**

```text
Prints the items found per host; with --dry-run nothing is written.
```


**Errors**

`--once` together with `--daemon` is a usage error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory wake-hub`

<!-- src: src/cli/wake_hub.rs:54 -->

**Purpose**: Run the same-host, content-free wake hub. Agents on one host connect over a Unix socket (mode 0600 in a 0700 directory, kernel peer credentials) and receive a wake hint when a message arrives. The hint is at most 256 bytes and never carries a message body: `{inbox_row_id, namespace, sender, digest, seq_high_watermark}`. The hub opens no database.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--socket` | path | no | Socket path. |
| `--hub-id` | string | no | Hub identity. |
| `--max-connections` | integer | no | Connection cap. |
| `--allowlist` | path | no | Public-key allowlist cache. Without it nobody is admitted. |
| `--publish-snapshot` | path | no | Packaging use: exit 0 published, 1 refused, 2 usage. |
| `--posture, --require-admits` | flags | no | Posture check; `--require-admits` makes it fail when nobody can be admitted. |
| `--health` | flag | no | Exit non-zero when the hub is unreachable. |
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory wake-hub --socket <socket-path> --hub-id <hub-id> --allowlist <allowlist-path>
ai-memory wake-hub --health --socket <socket-path>
```


**Response**

```text
--health exits 0 when the hub answers, non-zero otherwise.
```


**Errors**

The shipped verifier refuses every hello until the `a2a-hub/join/v1` delegation exists (#3468); create one with `ai-memory identity delegate`.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory wake-listen`

<!-- src: src/cli/wake_listen.rs:86 -->

**Purpose**: Wait for wakes for one agent and react to them. A bounded backstop poll (at most 60 seconds) is always armed, so a missed wake only delays delivery. Reconnects with jittered exponential backoff.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--agent-id` | string | yes | Agent to listen for. |
| `--socket, --hub-id` | string | no | Hub address and identity. |
| `--key-dir` | path | no | Key directory. |
| `--bundle` | path | no | Delegation bundle; default `<key-dir>/<agent-id>.a2a-hub.json`. |
| `--poll-secs` | integer | no | Backstop poll interval; above 60 is refused. |
| `--unread-only, --limit` | flag, integer | no | As for `inbox`. |
| `--json` | flag | no | One JSON line per wake. |
| `--exec` | string | no | Command to run per wake. Wake metadata is passed in environment variables, never the message body. |
| `--once` | flag | no | Exit after the first wake. |
| `--no-hub` | flag | no | Poll only. |


**Request**

```bash
ai-memory wake-listen --agent-id ai:agent-a --exec <handler-command> --json
```


**Response**

```text
One JSON line per wake with --json.
```


**Errors**

A poll interval above 60 seconds is refused. Without `--once` it exits 0 only after a requested stop.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

Treat the wake as a prompt to read the inbox, not as the message. See [Security](security.md) on untrusted message content.

### `ai-memory sync`

<!-- src: src/cli/sync.rs:21 -->

**Purpose**: One-shot sync with another database file.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `remote_db` | path | yes | The other database. |
| `--direction, -d` | string | no | `pull`, `push` or `merge` (default). |
| `--trust-source` | flag | no | Default off: records are restamped with the caller's id. |
| `--dry-run` | flag | no | Report only. |


**Request**

```bash
ai-memory sync <remote-db-path> --direction pull --dry-run
```


**Response**

```text
Prints a per-direction summary.
```


**Errors**

An unreadable or incompatible remote database is refused.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory sync-daemon`

<!-- src: src/cli/sync.rs:40 -->

**Purpose**: Continuously sync with federation peers (pull and push over HTTP).

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--peers` | string | yes | Comma list of peer URLs. |
| `--interval` | integer | no | Seconds between passes, default 2, minimum 1. |
| `--api-key` | string | no | Peer API key, sent to each peer as `X-API-Key`. It is accepted on the command line only: there is no environment variable and no config key for it today ([#10791](https://github.com/alphaonedev/ai-memory-mcp/issues/10791)). A command-line value is visible to every user of the host in the process list. To avoid it, authenticate to peers with a mutual-TLS client certificate (`--client-cert`, `--client-key`, `--ca-cert`) instead. See [Security](security.md). |
| `--batch-size` | integer | no | Default 500. |
| `--client-cert, --client-key` | path | no | mTLS client certificate and key; give both. |
| `--insecure-skip-server-verify` | flag | no | DANGEROUS: skips server certificate verification. |
| `--ca-cert` | path | no | CA certificate; conflicts with `--insecure-skip-server-verify`. |


**Request**

```bash
ai-memory sync-daemon --peers https://<peer-host>:<port> --client-cert <cert-path> --client-key <key-path> --ca-cert <ca-path>
```


**Response**

```text
Logs one line per pass.
```


**Errors**

A client certificate without its key (or the reverse) is refused.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory share`

<!-- src: src/cli/share.rs:53 -->

**Purpose**: Copy a memory to another agent. CLI form of `memory_share`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--memory-id` | string | yes | Full UUID or a unique prefix. |
| `--target-agent` | string | yes | Recipient. |
| `--why-trace` | string | conditional | Required when `AI_MEMORY_REQUIRE_WHY_TRACE=1`. |
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory --agent-id ai:agent-a share --memory-id <memory-id> --target-agent ai:agent-b --json
```


**Response**

```text
With --json: the fields of memory_share.
```


**Errors**

An ambiguous prefix or an unknown memory is refused.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory subscribe`

<!-- src: src/cli/commands/subscribe.rs:29 -->

**Purpose**: Register a webhook. CLI form of `memory_subscribe`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--url` | string | yes | Webhook URL. |
| `--events` | string | no | Comma list or `*`; default `*`. |
| `--secret` | string | conditional | Per-subscription HMAC key. It is a command-line secret and is visible in the process list. Prefer a server-wide `[hooks.subscription] hmac_secret` and omit this flag. |
| `--namespace-filter` | string | no | Namespace filter. |
| `--agent-filter` | string | no | Agent filter. |
| `--event-types` | string | no | Comma list of event types. |
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory --agent-id ai:agent-a subscribe --url https://hooks.example.invalid/ai-memory --events '*' --json
```


**Response**

```text
With --json: the fields of memory_subscribe.
```


**Errors**

Refused when no secret is available (neither the flag nor the server-wide key) or the URL fails the SSRF guard.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory unsubscribe`

<!-- src: src/cli/commands/unsubscribe.rs:27 -->

**Purpose**: Remove a subscription. CLI form of `memory_unsubscribe`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--id` | string | yes | Subscription id. |
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory --agent-id ai:agent-a unsubscribe --id <subscription-id> --json
```


**Response**

```text
With --json: {id, removed}.
```


**Errors**

`removed: false` for an unknown id.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory list-subscriptions`

<!-- src: src/cli/commands/list_subscriptions.rs:22 -->

**Purpose**: List the caller's subscriptions. CLI form of `memory_list_subscriptions`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory --agent-id ai:agent-a list-subscriptions --json
```


**Response**

```text
With --json: {count, subscriptions}.
```


**Errors**

Storage errors are printed to standard error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory subscription-replay`

<!-- src: src/cli/commands/subscription_replay.rs:23 -->

**Purpose**: List a subscription's deliveries since a time. CLI form of `memory_subscription_replay`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--subscription-id` | string | yes | Subscription id. |
| `--since` | string | yes | RFC 3339, inclusive lower bound on `delivered_at`. |
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory --agent-id ai:agent-a subscription-replay --subscription-id <subscription-id> --since 2026-01-01T00:00:00Z --json
```


**Response**

```text
With --json: {subscription_id, since, count, events}.
```


**Errors**

A malformed `--since` or a subscription the caller does not own is refused.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory subscription-dlq-list`

<!-- src: src/cli/commands/subscription_dlq_list.rs:24 -->

**Purpose**: List dead-lettered deliveries. CLI form of `memory_subscription_dlq_list`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--subscription-id` | string | no | Without it, every dead-letter row the caller owns. |
| `--limit` | integer | no | Default 100, ceiling 1000. |
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory --agent-id ai:agent-a subscription-dlq-list --limit 50 --json
```


**Response**

```text
With --json: {count, subscription_id, limit, entries}.
```


**Errors**

Storage errors are printed to standard error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory capture-turn`

<!-- src: src/cli/commands/capture_turn.rs:71 -->

**Purpose**: Record one conversation turn. CLI form of `memory_capture_turn`; the sink for `install claude-code --hook capture`. The body can also arrive on standard input as a Claude Code Stop payload.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--host-session-id` | string | yes | Host session id. |
| `--host-turn-index` | integer or `auto` | no | Default `auto`. |
| `--role` | string | yes | `user`, `assistant`, `tool_use`, `tool_result`, `system` or `other`. |
| `--content` | string | yes | Turn text. |
| `--host-kind, --host-version` | string | no | Host description. |
| `--namespace` | string | no | Target namespace. |
| `--quiet` | flag | no | Never fail: errors go to standard error and the exit code is 0, so a hook cannot break its host. |


**Request**

```bash
ai-memory --agent-id ai:agent-a capture-turn --host-session-id <session-id> --role user --content "hello" --quiet
```


**Response**

```text
Prints the memory id on success; with --quiet, nothing on failure.
```


**Errors**

Without `--quiet`, the errors of `memory_capture_turn` are returned with a non-zero exit.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory swarm-rewind`

<!-- src: src/cli/commands/swarm_rewind.rs:26 -->

**Purpose**: Contaminate everything derived from a bad root, reversibly. CLI form of `memory_swarm_rewind`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--to` | string | yes | Root memory id or checkpoint id. |
| `--max-depth` | integer | no | Traversal depth limit. |
| `--freeze-routine` | string | no | Repeatable; alias `--freeze-routines`. |
| `--auto-freeze-routines` | flag | no | Also freeze routines found in the swarm (#10646). |
| `--dry-run` | flag | no | Zero writes and no audit row. |
| `--include-recall-consumers` | flag | no | Also stamp recall consumers. |
| `--agent-id` | string | no | Issuer. |
| `--store-url` | string | no | Postgres store. |
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory swarm-rewind --to <root-memory-id> --dry-run --json
```


**Response**

```text
With --json: the fields of memory_swarm_rewind.
```


**Errors**

A tombstoned or quarantined root, or a stopped record plane, is refused.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory quota-status`

<!-- src: src/cli/commands/quota_status.rs:22 -->

**Purpose**: Show quota usage. CLI form of `memory_quota_status`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--principal` | string | no | Agent to report on. Deliberately not `--agent-id` (#3017). |
| `--namespace` | string | no | Namespace filter. |
| `--json` | flag | no | Structured output. |


**Request**

```bash
ai-memory quota-status --principal ai:agent-a --json
```


**Response**

```text
With --json: the shapes described for memory_quota_status.
```


**Errors**

Storage errors are printed to standard error.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory boot`

<!-- src: src/cli/boot.rs:156 -->
<!-- src: src/cli/boot.rs:112 -->

**Purpose**: Print the session-start memory context for a hook or wrapper. Safe to run with no arguments. The CLI form of the session start that `memory_session_start` serves over MCP.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--namespace` | string | no | Default: inferred from the working directory (git remote name, then directory name, then `global`). |
| `--limit` | integer | no | Maximum memories, clamped to 1..50. Default 10. |
| `--budget-tokens` | integer | no | Approximate token budget; 0 disables it. Default 4096. |
| `--format` | string | no | `text`, `json` or `toon`. Default `text`. |
| `--no-header` | flag | no | Omit the `# ai-memory boot context` header. |
| `--quiet` | flag | no | Exit 0 with empty output when the database is unavailable or empty. |
| `--cwd` | path | no | Directory used for namespace inference. |

**Request**

```bash
ai-memory boot --quiet --limit 10
```

**Response**

```text
# ai-memory boot context (...)
- [tier/id] title (ns=..., p=..., age)
```

**Errors**

Without `--quiet`, a database error goes to stderr and stdout holds the header only.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md). Hooks should pass `--quiet` so a failed boot never blocks the agent's first turn.

### `ai-memory wrap`

<!-- src: src/cli/wrap.rs:129 -->
<!-- src: src/cli/wrap.rs:72 -->

**Purpose**: Run another agent CLI with the boot context delivered as its system message.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `agent` | positional | yes | The agent CLI to run; it is looked up on `PATH`. |
| `--system-flag` | string | no | Deliver the message with this flag. |
| `--system-env` | string | no | Deliver the message in this environment variable. |
| `--message-file-flag` | string | no | Write the message to a temporary file and pass it with this flag. |
| `--no-boot` | flag | no | Skip the boot call. |
| `--limit` | integer | no | Forwarded to `boot --limit`. Default 10. |
| `--budget-tokens` | integer | no | Forwarded to `boot --budget-tokens`. Default 4096. |
| `trailing` | arguments | no | Passed to the agent CLI after `--`. |

**Request**

```bash
ai-memory wrap <agent-cli> -- <agent arguments>
```

**Response**

```text
The wrapped agent's own output; wrap exits with the agent's exit code.
```

**Errors**

The three delivery flags conflict with each other; an agent CLI not found on `PATH` is reported.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).

### `ai-memory recover-previous-session`

<!-- src: src/cli/commands/recover_previous_session.rs:54 -->

**Purpose**: Recover turns a crashed session never stored: read the host transcript and store the lost turns as memories.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `--host` | string | no | Transcript layout to read. Default `auto`, the newest transcript of any supported host. |
| `--transcript` | path | no | Read this transcript file instead. |
| `--since` | RFC3339 | no | Only lines at or after this time. Default: after the agent's last stored memory. |
| `--namespace` | string | no | Namespace for the recovered memories. |
| `--limit` | integer | no | Maximum transcript lines per run. Default 100. |
| `--dry-run` | flag | no | Report without writing. |
| `--quiet` | flag | no | Compact report for hook chaining. |
| `--json` | flag | no | Print the report as JSON. |
| `--store-url` | URL | no | Recover into a PostgreSQL store. |

**Request**

```bash
ai-memory recover-previous-session --quiet
```

**Response**

```text
A report: lines read, memories created and lines skipped; with --json, the report object.
```

**Errors**

An unknown `--host` or an unreadable `--transcript` is refused.

**Auth**

Runs as the agent id given by the global `--agent-id` flag or the `AI_MEMORY_AGENT_ID` environment variable, against the local database (`--db`) or, where noted, a remote store (`--store-url`). The CLI is trusted local access: it is not authenticated over a network. See [Security](security.md).
