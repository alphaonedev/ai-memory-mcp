---
published: false
---

# A2A MCP tools reference

Every MCP tool of the agent-to-agent family at this release. Each entry gives the purpose, parameters, a request and response example, errors, and the authentication and signing requirements. Source line cites sit in HTML comments beside each entry. See also the [overview](index.md), the [HTTP routes](http-routes.md) and the [CLI verbs](cli-verbs.md).

### `memory_notify`

<!-- src: src/mcp/tools/notify.rs:636 -->
<!-- src: src/mcp/tools/notify.rs:602 -->

**Purpose**: Deliver a message to another agent. The message is stored as a memory in the recipient's inbox namespace `_inbox/<target>`; the sender is the caller.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `target_agent_id` | string | yes | Recipient agent id. |
| `title` | string | yes | Subject line, at most 200 characters. |
| `payload` | string | yes | Message body. |
| `priority` | integer | no | Default 5; clamped to 1..=10. |
| `tier` | string | no | `short` (expires after 6 hours), `mid` (7 days) or `long` (no expiry). Default `short`. |
| `why_trace` | string | conditional | Required when `AI_MEMORY_REQUIRE_WHY_TRACE=1`. |
| `idempotency_key` | string | no | 1 to 128 characters from `A-Za-z0-9._:-`. A repeat returns the first delivery's id with `dedup_hit: true`. |


**Request**

```json
{
  "target_agent_id": "ai:agent-b",
  "title": "build finished",
  "payload": "branch green, ready for review",
  "priority": 5,
  "idempotency_key": "build-123"
}
```


**Response**

```json
{
  "id": "<memory-id>",
  "from": "ai:agent-a",
  "to": "ai:agent-b",
  "namespace": "_inbox/ai:agent-b",
  "tier": "short",
  "delivered_at": "<rfc3339>",
  "title": "build finished",
  "dedup_hit": false
}
```


**Errors**

- `target_agent_id is required`, `payload is required`, a missing title (`TITLE_REQUIRED`).
- `QUOTA_EXCEEDED` when the sender is over quota (see `memory_quota_status`).
- An invalid `idempotency_key` or `tier` is refused before any write.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_inbox`

<!-- src: src/mcp/tools/notify.rs:676 -->
<!-- src: src/mcp/tools/notify.rs:657 -->

**Purpose**: List messages addressed to an agent, newest first, from `_inbox/<agent_id>`. There is no read flag: a message is handled by `memory_delete` (never with `--hard`).

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `agent_id` | string | no | Defaults to the caller. Reading another agent's inbox is refused under the multi-tenant posture. |
| `unread_only` | boolean | no | Accepted and echoed but narrows nothing (issue #3730); every message is returned. |
| `limit` | integer | no | Default 50, capped at 500. |


**Request**

```json
{
  "limit": 20
}
```


**Response**

```json
{
  "agent_id": "ai:agent-b",
  "namespace": "_inbox/ai:agent-b",
  "count": 1,
  "unread_count": 1,
  "unread_only": false,
  "messages": [
    {
      "id": "<memory-id>",
      "from": "ai:agent-a",
      "title": "build finished",
      "payload": "branch green, ready for review",
      "priority": 5,
      "tier": "short",
      "created_at": "<rfc3339>",
      "from_agent_id": "ai:agent-a",
      "target_agent_id": "ai:agent-b"
    }
  ]
}
```


**Errors**

- A caller reading an inbox it does not own is refused.
- Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

Each message also carries `subject-key`, `content`, `namespace`, `metadata`, `updated_at`, `access_count` and `agent_id`.

### `memory_session_start`

<!-- src: src/mcp/tools/session_start.rs:40 -->
<!-- src: src/mcp/tools/session_start.rs:191 -->

**Purpose**: Load the recent memories an agent needs at the start of a session, so it begins with its own context. An agent calls it once when it starts; the CLI form is `ai-memory boot` and the HTTP form is `POST /api/v1/session/start`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | no | Only this namespace. Omitted: every namespace the caller may read, with the substrate namespaces `_inbox/*` and `_agents` withheld. |
| `limit` | integer | no | Default 10, capped at 50. |
| `format` | string | no | `json`, `toon` or `toon_compact`. Default `toon_compact`. |
| `agent_id` | string | no | Actor for the read-governance check when the session has no resolved identity; the resolved caller wins when present. |


**Request**

```json
{
  "namespace": "project-a",
  "limit": 10,
  "format": "json"
}
```


**Response**

```json
{
  "memories": [
    {"id": "<memory-id>", "title": "release plan", "tier": "long", "namespace": "project-a", "priority": 8}
  ],
  "count": 1,
  "mode": "session_start"
}
```


**Errors**

- An invalid `namespace` is refused with the validation error.
- `session_start denied by governance: <reason>` when a read-action rule refuses the caller.
- Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity, and returns only rows that identity may read: other agents' `scope=private` rows are filtered out. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. See [Security](security.md).

With an LLM configured the response also carries a `summary` (or `summary_degraded` when the summary failed), and a namespace with a standard carries it as a separate field. Near-duplicate rows are clustered; a representative row carries `similar_count`.

### `memory_agent_register`

<!-- src: src/mcp/tools/agent.rs:198 -->
<!-- src: src/mcp/tools/agent.rs:168 -->

**Purpose**: Register an agent identity in the roster. The `agent_id` is claimed, not attested: it proves nothing until a key is bound (see the `agents` CLI verb).

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `agent_id` | string | yes | Identity to register. |
| `agent_type` | string | yes | `human`, `system` or `ai:<name>`. |
| `capabilities` | array of string | no | Free-form capability tags. |
| `caller_agent_id` | string | no | Bound to the session identity under the multi-tenant posture (#3363). |
| `update` | boolean | no | Must be a boolean. Without it a re-registration that changes the type or capabilities is refused (#3372). |


**Request**

```json
{
  "agent_id": "ai:agent-a",
  "agent_type": "ai:example",
  "capabilities": [
    "coder"
  ]
}
```


**Response**

```json
{
  "registered": true,
  "id": "<memory-id>",
  "agent_id": "ai:agent-a",
  "agent_type": "ai:example",
  "capabilities": [
    "coder"
  ]
}
```


**Errors**

- `update must be a boolean`.
- A re-registration that would change an existing record without `update: true` is refused.
- Invalid `agent_id` or `agent_type` shapes are refused.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_agent_list`

<!-- src: src/mcp/tools/agent.rs:226 -->

**Purpose**: List every registered agent, ordered by `registered_at`.

**Parameters**

None.


**Request**

```json
{}
```


**Response**

```json
{
  "count": 1,
  "agents": [
    {
      "agent_id": "ai:agent-a",
      "agent_type": "ai:example",
      "capabilities": [
        "coder"
      ],
      "registered_at": "<rfc3339>"
    }
  ]
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_subscribe`

<!-- src: src/mcp/tools/subscribe.rs:49 -->
<!-- src: src/mcp/tools/subscribe.rs:20 -->

**Purpose**: Register a webhook that receives memory events. Deliveries are signed with HMAC-SHA256 in the `X-Ai-Memory-Signature` header. The secret is stored hashed only.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `url` | string | yes | `https` URL; `http` is accepted for loopback only. The SSRF guard rejects private addresses. |
| `events` | string | no | Comma list or `*`: `memory_store`, `memory_delete`, `memory_promote`. |
| `secret` | string | conditional | HMAC key. Required when no server-wide `[hooks.subscription] hmac_secret` is configured. |
| `namespace_filter` | string | no | Only events in this namespace. |
| `agent_filter` | string | no | Only events from this agent. |
| `event_types` | array of string | no | Finer event type filter. |


**Request**

```json
{
  "url": "https://hooks.example.invalid/ai-memory",
  "events": "*",
  "secret": "<hmac-secret>",
  "namespace_filter": "team/alpha"
}
```


**Response**

```json
{
  "id": "<subscription-id>",
  "url": "https://hooks.example.invalid/ai-memory",
  "events": "*",
  "namespace_filter": "team/alpha",
  "agent_filter": null,
  "created_by": "ai:agent-a"
}
```


**Errors**

- URL rejected by the SSRF guard or scheme check.
- No `secret` and no server-wide HMAC secret.
- Invalid `events` token.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md). The subscription is owned by the caller; only the owner can list or remove it.

### `memory_unsubscribe`

<!-- src: src/mcp/tools/subscribe.rs:78 -->

**Purpose**: Remove a subscription owned by the caller. Dead-letter rows are retained.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Subscription id. |


**Request**

```json
{
  "id": "<subscription-id>"
}
```


**Response**

```json
{
  "id": "<subscription-id>",
  "removed": true
}
```


**Errors**

`removed: false` when no such subscription exists for the caller.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_list_subscriptions`

<!-- src: src/mcp/tools/subscribe.rs:325 -->

**Purpose**: List the caller's subscriptions. Secrets are never returned.

**Parameters**

None.


**Request**

```json
{}
```


**Response**

```json
{
  "count": 1,
  "subscriptions": [
    {
      "id": "<subscription-id>",
      "url": "https://hooks.example.invalid/ai-memory",
      "events": "*",
      "created_by": "ai:agent-a"
    }
  ]
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_subscription_replay`

<!-- src: src/mcp/tools/subscribe.rs:358 -->
<!-- src: src/mcp/tools/subscribe.rs:346 -->

**Purpose**: List the deliveries of one subscription since a point in time, so a consumer can find what it missed. `ack` and `failed` are terminal; `pending` older than the 60 second settle window means a lost terminal write (#3659, #3735).

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `subscription_id` | string | yes | Subscription id. |
| `since` | string | yes | RFC 3339 timestamp; inclusive lower bound on `delivered_at`. |


**Request**

```json
{
  "subscription_id": "<subscription-id>",
  "since": "2026-01-01T00:00:00Z"
}
```


**Response**

```json
{
  "subscription_id": "<subscription-id>",
  "since": "2026-01-01T00:00:00Z",
  "count": 0,
  "events": []
}
```


**Errors**

- Missing or malformed `since`.
- A subscription the caller does not own is refused (owner only, #1115).

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_subscription_dlq_list`

<!-- src: src/mcp/tools/pending.rs:612 -->
<!-- src: src/mcp/tools/pending.rs:599 -->
<!-- src: src/mcp/tools/pending.rs:182 -->

**Purpose**: List dead-lettered webhook deliveries: deliveries that exhausted their retries.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `subscription_id` | string | no | Restrict to one subscription. |
| `limit` | integer | no | Maximum rows. |


**Request**

```json
{
  "subscription_id": "<subscription-id>",
  "limit": 50
}
```


**Response**

```json
{
  "count": 0,
  "subscription_id": "<subscription-id>",
  "limit": 50,
  "entries": []
}
```


**Errors**

Non-admin callers see only their own rows (#1118).

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_signal_send`

<!-- src: src/mcp/tools/signal.rs:691 -->
<!-- src: src/mcp/tools/signal.rs:598 -->

**Purpose**: Send a structured, signed signal to one agent or broadcast it to a namespace. Signals form threads through `correlation_id` and `in_reply_to`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace the signal lives in. |
| `from_agent` | string | yes | Required by the schema but IGNORED: authorship is bound to the signing key (#3171, #2996). |
| `subject` | string | yes | Short subject. Required by the schema (#10800 tracks the split of required fields). |
| `to_agent` | string | no | Recipient. Omit for a namespace broadcast. A blank recipient is refused (#4408). |
| `body` | object | no | JSON body. |
| `signal_type` | string | no | One of `authorize`, `notify`, `request`, `response`, `broadcast` (default `notify`). An invalid value is refused. |
| `in_reply_to` | string | no | Id of the signal being answered. |
| `correlation_id` | string | no | Thread id. |
| `reference_ids` | array of string | no | Related ids. |
| `ttl_secs` | integer | no | Time to live in seconds. |


**Request**

```json
{
  "namespace": "team/alpha",
  "from_agent": "ai:agent-a",
  "to_agent": "ai:agent-b",
  "signal_type": "request",
  "subject": "review please",
  "body": {
    "pr": "<ref>"
  },
  "correlation_id": "thread-1"
}
```


**Response**

```json
{
  "id": "<signal-id>",
  "attest_level": "<level>",
  "signal": {
    "id": "<signal-id>",
    "namespace": "team/alpha",
    "to_agent": "ai:agent-b",
    "signal_type": "request",
    "correlation_id": "thread-1"
  }
}
```


**Errors**

- Invalid `signal_type`.
- Blank `to_agent`.
- Missing `namespace`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md). The signal is signed before insert.

### `memory_signal_read`

<!-- src: src/mcp/tools/signal.rs:713 -->

**Purpose**: Fetch one signal by id and stamp its `read_at`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Signal id. |


**Request**

```json
{
  "id": "<signal-id>"
}
```


**Response**

```json
{
  "signal": {
    "id": "<signal-id>",
    "subject": "review please"
  },
  "verified": true
}
```


**Errors**

An unknown id returns `{ "signal": null }`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_signal_inbox`

<!-- src: src/mcp/tools/signal.rs:735 -->

**Purpose**: List unacknowledged signals addressed to an agent, newest first.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace to read. A missing or blank value is refused (`namespace is required`). |
| `to_agent` | string | no | Defaults to the caller. |
| `limit` | integer | no | Maximum rows. |


**Request**

```json
{
  "namespace": "team/alpha",
  "limit": 20
}
```


**Response**

```json
{
  "signals": [
    {
      "id": "<signal-id>",
      "subject": "review please"
    }
  ]
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_signal_thread`

<!-- src: src/mcp/tools/signal.rs:759 -->

**Purpose**: List every signal that shares a `correlation_id`, oldest first.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `correlation_id` | string | yes | Thread id. A blank or non-string value is an error. |


**Request**

```json
{
  "correlation_id": "thread-1"
}
```


**Response**

```json
{
  "signals": [
    {
      "id": "<signal-id>",
      "correlation_id": "thread-1"
    }
  ]
}
```


**Errors**

Blank or non-string `correlation_id`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_signal_ack`

<!-- src: src/mcp/tools/signal.rs:781 -->

**Purpose**: Acknowledge a signal so it leaves the inbox. Only the addressee may acknowledge.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Signal id. |


**Request**

```json
{
  "id": "<signal-id>"
}
```


**Response**

```json
{
  "acknowledged": true
}
```


**Errors**

- `id is required` for a missing or blank id.
- A non-addressee is refused.
- A namespace broadcast cannot be acknowledged (`a namespace broadcast has no addressee`).
- The first ack returns `true`; a repeat ack or an absent id returns `false`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_share`

<!-- src: src/mcp/tools/share.rs:296 -->
<!-- src: src/mcp/tools/share.rs:276 -->

**Purpose**: Copy one of your memories to another agent. The copy lands in `_shared/<from>→<to>/` with provenance.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `source_memory_id` | string | yes | Memory to copy. |
| `target_agent_id` | string | yes | Recipient. |
| `why_trace` | string | conditional | Required when `AI_MEMORY_REQUIRE_WHY_TRACE=1`. |


**Request**

```json
{
  "source_memory_id": "<memory-id>",
  "target_agent_id": "ai:agent-b"
}
```


**Response**

```json
{
  "shared_memory_id": "<memory-id>",
  "source_memory_id": "<memory-id>",
  "target_namespace": "_shared/ai:agent-a\u2192ai:agent-b",
  "target_agent_id": "ai:agent-b",
  "from_agent_id": "ai:agent-a"
}
```


**Errors**

`source memory <id> not found`; the same text is returned for memories in substrate namespaces, so their existence is not disclosed.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md).

### `memory_quota_status`

<!-- src: src/mcp/tools/quota_status.rs:124 -->
<!-- src: src/mcp/tools/quota_status.rs:106 -->

**Purpose**: Read quota usage. The response shape depends on which parameters are given.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `agent_id` | string | no | Restrict to one agent. |
| `namespace` | string | no | Restrict to one namespace. |


**Request**

```json
{
  "agent_id": "ai:agent-a",
  "namespace": "team/alpha"
}
```


**Response**

```json
{
  "agent_id": "ai:agent-a",
  "namespace": "team/alpha",
  "quota": {
    "used": 0,
    "limit": 0
  }
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) any identity-bearing parameter is bound to the session identity, and a mismatch is refused. Not separately signed by the caller; see [Security](security.md). This is a pure read and is not access-gated on the MCP path.

Shapes: both parameters give `{agent_id, namespace, quota}`; `agent_id` alone gives `{agent_id, namespace: "global", quota}`; `namespace` alone gives `{count, namespace, quotas}`; neither gives `{count, quotas}`. The field names inside `quota` are not pinned here because the code builds them from the storage row.

### `memory_action_create`

<!-- src: src/mcp/tools/action.rs:817 -->
<!-- src: src/mcp/tools/action.rs:44 -->

**Purpose**: Create a unit of work (an action) in a namespace. Actions form a dependency graph and move through a state machine; agents claim them with leases.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace of the action. |
| `kind` | string | yes | Free-form kind label. |
| `title` | string | yes | Short title. |
| `payload` | object | no | Work description. |
| `priority` | integer | no | Ordering hint. |
| `agent_id` | string | no | Creating agent; bound to the caller under multi-tenant. |
| `metadata` | object | no | Free-form metadata. |


**Request**

```json
{
  "namespace": "team/alpha",
  "kind": "review",
  "title": "review change",
  "payload": {
    "ref": "<ref>"
  },
  "priority": 5
}
```


**Response**

```json
{
  "id": "<action-id>",
  "action": {
    "id": "<action-id>",
    "namespace": "team/alpha",
    "state": "pending",
    "title": "review change"
  }
}
```


**Errors**

Missing required fields and storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_action_get`

<!-- src: src/mcp/tools/action.rs:839 -->
<!-- src: src/mcp/tools/action.rs:126 -->

**Purpose**: Fetch one action by id.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Action id. |


**Request**

```json
{
  "id": "<action-id>"
}
```


**Response**

```json
{
  "action": {
    "id": "<action-id>",
    "state": "pending"
  }
}
```


**Errors**

An unknown id returns `{ "action": null }`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_action_transition`

<!-- src: src/mcp/tools/action.rs:861 -->
<!-- src: src/mcp/tools/action.rs:152 -->

**Purpose**: Move an action to a new state. States: `pending`, `claimed`, `in_progress`, `done`, `failed`, `abandoned`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Action id. |
| `to` | string | yes | Target state. |
| `claimed_by` | string | no | Agent claiming the action when moving to `claimed`. |


**Request**

```json
{
  "id": "<action-id>",
  "to": "claimed",
  "claimed_by": "ai:agent-a"
}
```


**Response**

```json
{
  "action": {
    "id": "<action-id>",
    "state": "claimed"
  }
}
```


**Errors**

- `action not found: <id>`.
- An invalid target state or a disallowed transition is refused.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_action_list`

<!-- src: src/mcp/tools/action.rs:883 -->
<!-- src: src/mcp/tools/action.rs:251 -->

**Purpose**: List actions, optionally filtered by namespace and state.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | no | Namespace filter. |
| `state` | string | no | State filter. |
| `limit` | integer | no | Maximum rows. |


**Request**

```json
{
  "namespace": "team/alpha",
  "state": "pending",
  "limit": 20
}
```


**Response**

```json
{
  "actions": [
    {
      "id": "<action-id>",
      "state": "pending"
    }
  ]
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_action_add_edge`

<!-- src: src/mcp/tools/action.rs:905 -->
<!-- src: src/mcp/tools/action.rs:285 -->

**Purpose**: Add a typed dependency edge between two actions. Types: `requires`, `unlocks`, `blocks`, `gated_by`, `sibling`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `from_action` | string | yes | Source action id. |
| `to_action` | string | yes | Target action id. |
| `edge_type` | string | yes | Edge type. |


**Request**

```json
{
  "from_action": "<action-id-1>",
  "to_action": "<action-id-2>",
  "edge_type": "requires"
}
```


**Response**

```json
{
  "ok": true
}
```


**Errors**

An invalid edge type returns `invalid edge_type`. A self-edge returns `refused self-edge ...: an action cannot depend on itself`. An edge that would close a cycle in the ordering graph returns `refused edge ...: it would close a cycle in the action ordering DAG (mutual deadlock)`. A caller that does not own both endpoints is refused by the object-owner check.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_action_edges`

<!-- src: src/mcp/tools/action.rs:927 -->
<!-- src: src/mcp/tools/action.rs:354 -->

**Purpose**: List the edges of one action.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Action id. |


**Request**

```json
{
  "id": "<action-id>"
}
```


**Response**

```json
{
  "edges": [
    {
      "from_action": "<action-id-1>",
      "to_action": "<action-id-2>",
      "edge_type": "requires"
    }
  ]
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_action_frontier`

<!-- src: src/mcp/tools/action.rs:949 -->
<!-- src: src/mcp/tools/action.rs:388 -->

**Purpose**: List the actions that are ready to start: pending actions that no unfinished action blocks.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace to read. A missing or blank value is refused (`namespace is required`). |
| `limit` | integer | no | Default 20. |


**Request**

```json
{
  "namespace": "team/alpha",
  "limit": 20
}
```


**Response**

```json
{
  "actions": [
    {
      "id": "<action-id>",
      "state": "pending"
    }
  ]
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_action_next`

<!-- src: src/mcp/tools/action.rs:976 -->
<!-- src: src/mcp/tools/action.rs:422 -->

**Purpose**: Pick the next ready action for an agent.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace to read. A missing or blank value is refused (`namespace is required`). |
| `agent_id` | string | no | Agent the pick is for. |


**Request**

```json
{
  "namespace": "team/alpha",
  "agent_id": "ai:agent-a"
}
```


**Response**

```json
{
  "action": {
    "id": "<action-id>",
    "state": "pending"
  }
}
```


**Errors**

When nothing is ready the action is `null`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_lease_acquire`

<!-- src: src/mcp/tools/action.rs:998 -->
<!-- src: src/mcp/tools/action.rs:504 -->

**Purpose**: Take the single-holder lease on an action for a time-to-live. A lapsed lease is swept, and an action still in `claimed` returns to `pending` (#2419).

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `action_id` | string | yes | Action to lease. |
| `holder` | string | yes | Agent taking the lease. |
| `ttl_secs` | integer | no | Default 60. |


**Request**

```json
{
  "action_id": "<action-id>",
  "holder": "ai:agent-a",
  "ttl_secs": 60
}
```


**Response**

```json
{
  "lease": {
    "action_id": "<action-id>",
    "holder": "ai:agent-a",
    "expires_at": "<rfc3339>"
  }
}
```


**Errors**

- `action not found: <id>`.
- The lease is refused while another holder has an unexpired lease.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_lease_renew`

<!-- src: src/mcp/tools/action.rs:1022 -->
<!-- src: src/mcp/tools/action.rs:573 -->

**Purpose**: Extend a lease the caller holds. The holder is bound to the caller under multi-tenant (#3361).

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `action_id` | string | yes | Leased action. |
| `holder` | string | yes | Current holder. |
| `ttl_secs` | integer | no | Default 60. |


**Request**

```json
{
  "action_id": "<action-id>",
  "holder": "ai:agent-a",
  "ttl_secs": 60
}
```


**Response**

```json
{
  "lease": {
    "action_id": "<action-id>",
    "holder": "ai:agent-a",
    "expires_at": "<rfc3339>"
  }
}
```


**Errors**

`no lease held by <holder> on <action_id>`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_lease_release`

<!-- src: src/mcp/tools/action.rs:1049 -->
<!-- src: src/mcp/tools/action.rs:614 -->

**Purpose**: Release a lease early.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `action_id` | string | yes | Leased action. |
| `holder` | string | yes | Current holder. |


**Request**

```json
{
  "action_id": "<action-id>",
  "holder": "ai:agent-a"
}
```


**Response**

```json
{
  "released": true
}
```


**Errors**

`released: false` when the caller held no lease.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_lease_get`

<!-- src: src/mcp/tools/action.rs:1074 -->
<!-- src: src/mcp/tools/action.rs:638 -->

**Purpose**: Read the current lease on an action.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `action_id` | string | yes | Action id. |


**Request**

```json
{
  "action_id": "<action-id>"
}
```


**Response**

```json
{
  "lease": {
    "action_id": "<action-id>",
    "holder": "ai:agent-a",
    "expires_at": "<rfc3339>"
  }
}
```


**Errors**

`lease` is `null` when no lease is held.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_checkpoint_create`

<!-- src: src/mcp/tools/checkpoint.rs:586 -->
<!-- src: src/mcp/tools/checkpoint.rs:34 -->

**Purpose**: Create a checkpoint: a gate that holds a workflow until it is resolved by an approval, an external signal, a predicate or a deadline.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace. |
| `title` | string | yes | Short title. |
| `condition_type` | string | no | `approval` (default), `external_signal`, `condition_predicate` or `deadline`. |
| `condition` | object | no | Condition body for the type. |
| `created_by` | string | no | Creating agent. |
| `deadline_at` | string | no | RFC 3339 deadline. |
| `metadata` | object | no | Free-form metadata. |


**Request**

```json
{
  "namespace": "team/alpha",
  "title": "release gate",
  "condition_type": "approval"
}
```


**Response**

```json
{
  "id": "<checkpoint-id>",
  "checkpoint": {
    "id": "<checkpoint-id>",
    "state": "pending",
    "condition_type": "approval"
  }
}
```


**Errors**

Missing required fields and storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_checkpoint_resolve`

<!-- src: src/mcp/tools/checkpoint.rs:608 -->
<!-- src: src/mcp/tools/checkpoint.rs:189 -->

**Purpose**: Resolve or reject a checkpoint. The resolution is signed with the node keypair when one is available, and the response reports the attestation level.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Checkpoint id. |
| `state` | string | yes | `resolved` or `rejected`. |
| `resolved_by` | string | yes | Resolver agent id, validated as an agent id. It must be the caller unless a valid `signature` from the named resolver's enrolled key is given. |
| `resolution` | string | no | Structured resolution payload, as a string. |
| `resolution_note` | string | no | Free-text note. |
| `signature` | string | no | Detached Ed25519 signature, URL-safe base64 (epoch-advance lane). |
| `resolved_at` | string | no | RFC 3339 resolution time. |


**Request**

```json
{
  "id": "<checkpoint-id>",
  "state": "resolved",
  "resolution_note": "approved after review"
}
```


**Response**

```json
{
  "checkpoint": {
    "id": "<checkpoint-id>",
    "state": "resolved"
  },
  "attest_level": "<level>"
}
```


**Errors**

- `checkpoint not found: <id>`.
- An invalid `state` is refused.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_checkpoint_query`

<!-- src: src/mcp/tools/checkpoint.rs:630 -->
<!-- src: src/mcp/tools/checkpoint.rs:416 -->

**Purpose**: List checkpoints, optionally filtered.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace to read. |
| `condition_type` | string | no | Condition type filter. |
| `state` | string | no | State filter. |
| `limit` | integer | no | Maximum rows. |


**Request**

```json
{
  "namespace": "team/alpha",
  "state": "pending"
}
```


**Response**

```json
{
  "checkpoints": [
    {
      "id": "<checkpoint-id>",
      "state": "pending"
    }
  ]
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_checkpoint_verify`

<!-- src: src/mcp/tools/checkpoint.rs:652 -->
<!-- src: src/mcp/tools/checkpoint.rs:460 -->

**Purpose**: Verify the signature on a resolved checkpoint.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Checkpoint id. |


**Request**

```json
{
  "id": "<checkpoint-id>"
}
```


**Response**

```json
{
  "checkpoint": {
    "id": "<checkpoint-id>",
    "state": "resolved"
  },
  "verified": true
}
```


**Errors**

An unknown id returns `checkpoint: null` and `verified: false`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_routine_create`

<!-- src: src/mcp/tools/routine.rs:438 -->
<!-- src: src/mcp/tools/routine.rs:46 -->

**Purpose**: Create a routine: a reusable template that expands into a set of actions when run. Placeholders use `{{param}}`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace. |
| `name` | string | yes | Routine name. |
| `template` | object | no | Action and edge declarations with `{{param}}` placeholders. Defaults to `{}`. |
| `parameters` | array of string | no | Declared parameter names. Defaults to `[]`. |
| `created_by` | string | no | Creating agent. |
| `metadata` | object | no | Free-form metadata. |


**Request**

```json
{
  "namespace": "team/alpha",
  "name": "release-prep",
  "template": {
    "title": "prepare {{version}}"
  },
  "parameters": {
    "version": "string"
  }
}
```


**Response**

```json
{
  "id": "<routine-id>",
  "routine": {
    "id": "<routine-id>",
    "state": "draft",
    "name": "release-prep"
  }
}
```


**Errors**

Missing required fields and storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_routine_freeze`

<!-- src: src/mcp/tools/routine.rs:460 -->
<!-- src: src/mcp/tools/routine.rs:140 -->

**Purpose**: Freeze a routine so its template can no longer change, and attest it.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Routine id. |


**Request**

```json
{
  "id": "<routine-id>"
}
```


**Response**

```json
{
  "routine": {
    "id": "<routine-id>",
    "state": "frozen"
  },
  "attest_level": "<level>"
}
```


**Errors**

`routine not found: <id>`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_routine_run`

<!-- src: src/mcp/tools/routine.rs:482 -->
<!-- src: src/mcp/tools/routine.rs:208 -->

**Purpose**: Run a frozen routine with arguments, creating the actions its template describes.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `routine_id` | string | yes | Routine id. |
| `arguments` | object | yes | `{{param}} -> value` bindings substituted into the template. |
| `id` | string | no | Legacy alias for `routine_id` (#3171); prefer `routine_id`. |


**Request**

```json
{
  "routine_id": "<routine-id>",
  "arguments": {
    "version": "1.2.3"
  }
}
```


**Response**

```json
{
  "run": {
    "id": "<run-id>",
    "state": "completed"
  },
  "created_action_ids": [
    "<action-id>"
  ]
}
```


**Errors**

A failed run returns `{ "run": {...}, "error": "<text>" }`. An unknown routine is refused.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_routine_status`

<!-- src: src/mcp/tools/routine.rs:504 -->
<!-- src: src/mcp/tools/routine.rs:305 -->

**Purpose**: Read one routine run.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `run_id` | string | yes | Run id. |
| `id` | string | no | Legacy alias for `run_id` (#3171); prefer `run_id`. |


**Request**

```json
{
  "run_id": "<run-id>"
}
```


**Response**

```json
{
  "run": {
    "id": "<run-id>",
    "state": "completed"
  }
}
```


**Errors**

`run` is `null` when nothing matches.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_routine_list`

<!-- src: src/mcp/tools/routine.rs:526 -->
<!-- src: src/mcp/tools/routine.rs:330 -->

**Purpose**: List routines.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace to read. |
| `state` | string | no | `draft` or `frozen`. |
| `limit` | integer | no | Maximum rows. |


**Request**

```json
{
  "namespace": "team/alpha",
  "state": "frozen"
}
```


**Response**

```json
{
  "routines": [
    {
      "id": "<routine-id>",
      "state": "frozen"
    }
  ]
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_check_agent_action`

<!-- src: src/mcp/tools/check_agent_action.rs:333 -->
<!-- src: src/mcp/tools/check_agent_action.rs:280 -->
<!-- src: src/mcp/tools/check_agent_action.rs:50 -->

**Purpose**: Ask the governance rules whether an action would be allowed, without performing it. Read-only. Rule mutation is not available over MCP; use `ai-memory rules --sign` or the signed HTTP admin endpoints. The CLI form is `ai-memory governance check-action`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `kind` | string | yes | Action kind. |
| `command` | string | no | Command line for a command kind. |
| `cwd` | string | no | Working directory. |
| `path` | string | no | Path for a file kind. |
| `byte_estimate` | integer | no | Size estimate for a write kind. |
| `host` | string | no | Host for a network kind. |
| `scheme` | string | no | URL scheme. |
| `binary` | string | no | Binary name. |
| `args` | array of string | no | Binary arguments. |
| `custom_kind` | string | no | Custom kind name, for `kind=custom`. |
| `kind_inner` | string | no | Legacy alias for `custom_kind` (#3171); prefer `custom_kind`. |
| `agent_id` | string | no | Agent the check is evaluated for. |


**Request**

```json
{
  "kind": "command",
  "command": "ls",
  "cwd": "/work",
  "agent_id": "ai:agent-a"
}
```


**Response**

```json
{
  "decision": "Allow",
  "kind": "command",
  "agent_id": "ai:agent-a"
}
```


**Errors**

`unknown kind <kind>` for a kind the rules do not know. The decision is `Allow`, `Refuse` or `Warn`.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_pending_list`

<!-- src: src/mcp/tools/pending.rs:33 -->
<!-- src: src/mcp/tools/pending.rs:286 -->

**Purpose**: List governance actions waiting for approval.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `status` | string | no | Omit to list rows of ALL statuses. |
| `limit` | integer | no | Capped at 1000. |


**Request**

```json
{
  "status": "pending",
  "limit": 50
}
```


**Response**

```json
{
  "count": 1,
  "pending": [
    {
      "id": "<pending-id>",
      "status": "pending"
    }
  ]
}
```


**Errors**

Storage errors are returned as the tool error text.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_pending_approve`

<!-- src: src/mcp/tools/pending.rs:96 -->
<!-- src: src/mcp/tools/pending.rs:71 -->
<!-- src: src/mcp/tools/pending.rs:411 -->

**Purpose**: Approve a pending governance action. The approver is bound to the session identity under multi-tenant; a self-approval or an unregistered approver is refused and written to the audit chain.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Pending id. |
| `remember` | string | no | `once` or `session`. `forever` is refused (#3394). |
| `approvals` | array of object | no | m-of-n approval signatures `{pubkey, signature}` (R40). |
| `agent_id` | string | no | Approver; bound to the caller under multi-tenant. |


**Request**

```json
{
  "id": "<pending-id>",
  "remember": "once"
}
```


**Response**

```json
{
  "approved": true,
  "id": "<pending-id>",
  "decided_by": "ai:agent-a",
  "executed": true,
  "memory_id": "<memory-id>",
  "remember": "once"
}
```


**Errors**

- `approved: false, status: "pending"` with the signed votes and quorum while a signed quorum is unmet.
- `approved: false` with `reason: CONSENSUS_NOT_REACHED`, `votes` and `quorum` while a consensus approver rule is unmet.
- `forever` for `remember` is refused.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_pending_reject`

<!-- src: src/mcp/tools/pending.rs:135 -->
<!-- src: src/mcp/tools/pending.rs:117 -->

**Purpose**: Reject a pending governance action. The response carries `rejected: true`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Pending id. |
| `remember` | string | no | `once`, `session` or `forever` (parsed by `parse_remember_param`). |
| `agent_id` | string | no | Rejecting agent; bound to the caller under multi-tenant. |


**Request**

```json
{
  "id": "<pending-id>"
}
```


**Response**

```json
{
  "rejected": true,
  "id": "<pending-id>",
  "decided_by": "<agent-id>",
  "remember": "once"
}
```


**Errors**

`pending action not found or already decided: <id>` for an absent or already decided id. A caller that is not an eligible approver is refused with the reject-refused text and the action stays pending. A missing `id` returns the id-required error. (`src/mcp/tools/pending.rs:1194-1269`.)

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md).

### `memory_capture_turn`

<!-- src: src/mcp/tools/capture_turn.rs:219 -->
<!-- src: src/mcp/tools/capture_turn.rs:107 -->

**Purpose**: Record one conversation turn from an agent host as a memory. Idempotent on `(host_session_id, host_turn_index)`. The signed form lets a host vouch for its own turns.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `host_session_id` | string | yes | Host session id. |
| `host_turn_index` | integer | yes | Turn index within the session. |
| `role` | string | yes | `user`, `assistant`, `tool_use`, `tool_result`, `system` or `other`. |
| `content` | string | yes | Turn text. |
| `host_kind` | string | no | Default `unknown`. |
| `host_version` | string | no | Host version. |
| `tool_calls` | array | no | Accepted but IGNORED (#3171). |
| `timestamp_iso` | string | no | RFC 3339 turn time. |
| `host_signature_b64` | string | no | Signature over `host_session_id`, 0x00, `host_turn_index`, 0x00, `role`, 0x00, `content`. Give it together with `host_pubkey_b64`. |
| `host_pubkey_b64` | string | no | Host public key; it must be enrolled first. |
| `namespace` | string | no | Target namespace. |
| `metadata` | object | no | A `metadata.agent_id` must agree with the caller. |
| `capability` | string | no | `cap1:` capability token (#1827). |


**Request**

```json
{
  "host_session_id": "<session-id>",
  "host_turn_index": 3,
  "role": "assistant",
  "content": "done",
  "host_kind": "example-host"
}
```


**Response**

```json
{
  "memory_id": "<memory-id>",
  "dedup_hit": false,
  "layer": "L4",
  "agent_id": "ai:agent-a",
  "attest_level": "self_signed",
  "elapsed_ms": 4
}
```


**Errors**

- `HOST_PUBKEY_NOT_ENROLLED: <pubkey>` for an unenrolled key.
- Supplying only one of signature and public key is an error.
- A repeat returns `dedup_hit: true` without `attest_level`.
- Governance may return `{status: "ask", reason, action, namespace}` or `{status: "pending", pending_id, ...}` instead of storing.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md). `attest_level` is `signed_by_peer` when the host signature verified, otherwise `self_signed`.

### `memory_swarm_rewind`

<!-- src: src/mcp/tools/swarm_rewind.rs:72 -->
<!-- src: src/mcp/tools/swarm_rewind.rs:30 -->
<!-- src: src/mcp/tools/swarm_rewind.rs:212 -->

**Purpose**: Mark everything derived from a bad root or checkpoint as contaminated, reversibly, and append ONE signed `swarm.rewind` event. Idempotent. Refused while the record plane is stopped or when the root is already tombstoned or quarantined.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `to` | string | yes | Root memory id or checkpoint id. |
| `max_depth` | integer | no | Traversal depth limit. |
| `freeze_routines` | array of string | no | Routine ids to freeze. |
| `dry_run` | boolean | no | Report only; write nothing. |
| `include_recall_consumers` | boolean | no | Also stamp memories that recalled the root. |
| `agent_id` | string | no | Issuer; bound to the caller under multi-tenant. |


**Request**

```json
{
  "to": "<root-memory-id>",
  "dry_run": true
}
```


**Response**

```json
{
  "root_id": "<root-memory-id>",
  "target_kind": "memory",
  "dry_run": true,
  "already_rewound": false,
  "descendants_total": 0,
  "truncated": false,
  "signed_event_id": null,
  "cost": {
    "tokens_total": 0,
    "usd": 0
  }
}
```


**Errors**

- A governance decision of ask returns `{status: "ask", reason, action, root_id}`.
- A tombstoned or quarantined root, or a stopped record plane, is refused.

**Auth**

Runs as the MCP session's agent identity. Under the multi-tenant posture (`AI_MEMORY_AGENT_ID`) identity-bearing parameters are bound to the session identity. See [Security](security.md). The `swarm.rewind` event is signed.

Full response keys: `root_id, target_kind, dry_run, already_rewound, root_contaminated, descendants_stamped, descendants_already_contaminated, descendants_skipped_system_only, descendants_total, truncated, max_depth_reached, include_recall_consumers, recall_consumers_found, routines_requested, routines_frozen, frozen_routine_ids, auto_discovered_routine_ids, signed_event_id` and `cost{scope_key, tokens_written, tokens_recalled, tokens_total, micro_usd, usd, write_events, recall_events}`.

