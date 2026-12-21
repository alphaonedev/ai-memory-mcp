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

### `ai-memory pending`

<!-- src: src/cli/agents.rs:237 (PendingArgs), :243 (actions) -->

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

### `ai-memory identity`

<!-- src: src/cli/identity.rs:139 -->

**Purpose**: Manage an agent's local signing keys. The key directory is `--key-dir` or `AI_MEMORY_KEY_DIR`; the Linux default is under `~/.config/ai-memory/keys/`.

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

The flags of the lineage and recovery subcommands are defined in `src/cli/identity.rs`; run `ai-memory identity <subcommand> --help` for the exact set.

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

`prune` asks for confirmation unless `--yes` is given.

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
| `--api-key` | string | no | Peer API key. This is a command-line secret and is visible in the process list; prefer the environment or a config file and see [Security](security.md). |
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

