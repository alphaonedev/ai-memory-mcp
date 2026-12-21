---
published: false
---

# A2A HTTP routes reference

Every HTTP route of the agent-to-agent family. Placeholders in angle brackets (`<host>`, `<port>`, `<agent-id>`) stand for values you supply; no real host, key or token appears in these pages. See [MCP tools](mcp-tools.md), [CLI verbs](cli-verbs.md) and [Security](security.md).

### `POST /api/v1/notify`

<!-- src: src/handlers/subscriptions.rs:150 -->
<!-- src: src/handlers/subscriptions.rs:76 -->

**Purpose**: HTTP form of `memory_notify`: deliver a message to another agent's inbox.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `target_agent_id` | string | yes | Recipient. |
| `title` | string | yes | Subject. |
| `payload` | string | one of | Body. `content` is accepted as an alias; one of the two is required. |
| `priority` | integer | no | Clamped to 1..=10. |
| `tier` | string | no | `short`, `mid` or `long`. Default `short`. |
| `agent_id` | string | no | Must match the header identity. |
| `why_trace` | string | conditional | Required when `AI_MEMORY_REQUIRE_WHY_TRACE=1`. |
| `idempotency_key` | string | no | 1 to 128 characters of `A-Za-z0-9._:-`. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/notify" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"target_agent_id":"ai:agent-b","title":"build finished","payload":"green"}'
```


**Response**

```json
{"id": "<memory-id>", "from": "ai:agent-a", "to": "ai:agent-b", "namespace": "_inbox/ai:agent-b", "tier": "short", "delivered_at": "<rfc3339>", "title": "build finished", "dedup_hit": false}
```


**Errors**

- 201 on a new delivery; 200 with `dedup_hit: true` on a repeat of the same key.
- 400: `payload or content is required`, an invalid target, an invalid idempotency key, an invalid tier.
- 403 `AGENT_ID_BODY_MISMATCH` when a body `agent_id` differs from the header identity.
- 409 when the same idempotency key arrives with different content; the body carries `original_id`.
- `QUOTA_EXCEEDED` when the sender is over quota.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). The caller is the `X-Agent-Id` header only; a body `agent_id` cannot override it (#901).

### `GET /api/v1/inbox`

<!-- src: src/handlers/hook_subscribers.rs:44 -->
<!-- src: src/handlers/hook_subscribers.rs:35 -->

**Purpose**: HTTP form of `memory_inbox`: list messages addressed to the caller.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `agent_id` | string (query) | no | Defaults to the caller; a different agent is refused. |
| `unread_only` | boolean (query) | no | Accepted; narrows nothing (#3730). |
| `limit` | integer (query) | no | Default 50, capped at 500. |


**Request**

```bash
curl -X GET "https://<host>:<port>/api/v1/inbox?limit=20" \
  -H "X-Agent-Id: <agent-id>"
```


**Response**

```json
{"agent_id": "ai:agent-a", "namespace": "_inbox/ai:agent-a", "count": 0, "unread_count": 0, "unread_only": false, "messages": []}
```


**Errors**

- 403 when the query `agent_id` names another agent (identity check runs first, #2096).
- 500 on a storage error.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/session/start`

<!-- src: src/handlers/hook_subscribers.rs:1494 -->
<!-- src: src/handlers/hook_subscribers.rs:1485 -->
<!-- src: src/handlers/routes.rs:117 -->

**Purpose**: HTTP form of `memory_session_start`: the recent memories an agent loads when its session starts, read from the configured store (SQLite or PostgreSQL).

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string (body) | no | Only this namespace. Omitted: every readable namespace, with `_inbox/*` and `_agents` withheld. |
| `limit` | integer (body) | no | Default 10, capped at 50. |
| `agent_id` | string (body) | no | Caller id when no `X-Agent-Id` header is sent. When both are sent they must match. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/session/start" \
  -H "Content-Type: application/json" \
  -H "X-Agent-Id: <agent-id>" \
  -d '{"namespace": "project-a", "limit": 10}'
```


**Response**

```json
{"memories": [{"id": "<memory-id>", "title": "release plan", "tier": "long", "namespace": "project-a"}], "count": 1, "mode": "session_start", "session_id": "<uuid>"}
```


**Errors**

- 400 `invalid agent_id` when the body `agent_id` fails validation.
- 400 `agent_id body parameter does not match X-Agent-Id header`.
- 400 when `namespace` is invalid or the read-governance check refuses the caller (the error text says why).
- 403 when the named agent is not the proven principal under the enforcing identity mode, or the presented key is not bound to that agent (`attested_identity_required`).
- 500 on a storage error.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Only rows the caller may read are returned. The `session_id` is advisory and not stored.

### `GET /api/v1/inbox/stream`

<!-- src: src/handlers/inbox_stream.rs:88 -->

**Purpose**: Server-sent events that wake a recipient when a message arrives. The stream carries wake metadata only, never message bodies; fetch the message with `GET /api/v1/inbox`.

**Parameters**

None.


**Request**

```bash
curl -N -X GET "https://<host>:<port>/api/v1/inbox/stream" \
  -H "X-Agent-Id: <agent-id>"
```


**Response**

```text
event: agent_notified
data: {"...wake metadata..."}

: keepalive
```


**Errors**

- 403 `attested_identity_required` when identity enforcement is on and the principal is only claimed, not attested (#2154).
- A `lagged` frame is sent when the subscriber fell more than `INBOX_WAKE_BROADCAST_CAPACITY` behind; re-read the inbox when you see it.
- A keepalive comment is sent every 15 seconds.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Identity is decided once when the stream opens and only that recipient's frames are sent.

### `POST /api/v1/subscriptions`

<!-- src: src/handlers/subscriptions.rs:457 -->
<!-- src: src/handlers/subscriptions.rs:436 -->

**Purpose**: HTTP form of `memory_subscribe`: register a webhook.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `url` | string | one of | Webhook URL. `url` or `namespace` is required. |
| `events` | string | no | Comma list or `*`. |
| `secret` | string | conditional | Per-subscription HMAC key; required when no server-wide `[hooks.subscription] hmac_secret` exists. |
| `namespace_filter` | string | no | Namespace filter. |
| `agent_filter` | string | no | Agent filter. |
| `namespace` | string | no | Namespace shape used by the S33 clients. |
| `agent_id` | string | no | Must equal the caller. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/subscriptions" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  --data-binary @<body-file>
```

The body file holds `{"url":"https://hooks.example.invalid/ai-memory","events":"*","secret":"<hmac-secret>"}` and is readable only by its owner. A secret written into the command line (`-d '{..."secret":...}'`) is visible to every user of the host in the process list; reading the body from a file keeps it out of argv. To avoid a per-subscription secret altogether, set the server-wide `[hooks.subscription] hmac_secret` (see [Configuration](configuration.md)) and leave `secret` out.


**Response**

```json
{"id": "<subscription-id>", "url": "https://hooks.example.invalid/ai-memory", "events": "*", "created_by": "ai:agent-a"}
```


**Errors**

- 201 on create.
- 400 `url or namespace is required`.
- 400 when neither a per-subscription secret nor the server-wide HMAC secret is set.
- 403 `SUBSCRIBE_REQUIRES_IDENTITY` (`code: IDENTITY_REQUIRED`) for an anonymous caller (#3775).
- 403 `AGENT_ID_BODY_MISMATCH` when the body `agent_id` differs from the caller.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `DELETE /api/v1/subscriptions`

<!-- src: src/handlers/subscriptions.rs:798 -->
<!-- src: src/handlers/subscriptions.rs:788 -->

**Purpose**: HTTP form of `memory_unsubscribe`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string (query) | one of | Subscription id. |
| `agent_id` | string (query) | with namespace | Must match the caller (#874). |
| `namespace` | string (query) | with agent_id | Namespace of the subscription. |


**Request**

```bash
curl -X DELETE "https://<host>:<port>/api/v1/subscriptions?id=<subscription-id>" \
  -H "X-Agent-Id: <agent-id>"
```


**Response**

```json
{"id": "<subscription-id>", "removed": true}
```


**Errors**

- 400 `id or (agent_id, namespace) required`.
- 403 `AGENT_ID_QUERY_MISMATCH` for a query `agent_id` that differs from the caller.
- 403 `NOT_OWNER` for another owner's subscription (#3407).
- `removed: false` for an unknown id.
- The postgres backend adds `storage_backend: "postgres"`.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `GET /api/v1/subscriptions`

<!-- src: src/handlers/subscriptions.rs:1043 -->
<!-- src: src/handlers/subscriptions.rs:1038 -->

**Purpose**: HTTP form of `memory_list_subscriptions`. Secrets are never returned.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `agent_id` | string (query) | no | Must match the caller. |


**Request**

```bash
curl -X GET "https://<host>:<port>/api/v1/subscriptions" \
  -H "X-Agent-Id: <agent-id>"
```


**Response**

```json
{"count": 0, "subscriptions": []}
```


**Errors**

403 when the query `agent_id` names another agent.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/a2a`

<!-- src: src/handlers/a2a.rs:95 -->

**Purpose**: A2A protocol endpoint (JSON-RPC 2.0). An external A2A client sends a message to this daemon and receives a task. `SendMessage` is answered synchronously and delivers the message text to the caller's inbox with the subject `A2A SendMessage`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `A2A-Version` | header | no | Absent or `1.0`. Anything else gives -32009 (HTTP 400). |
| `Content-Type` | header | yes | `application/json`. |
| `method` | string | yes | `SendMessage`, `GetTask`, `ListTasks` or `CancelTask`. |
| `params` | object | yes | Method parameters; see below. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/a2a" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -H "A2A-Version: 1.0" \
  -d '{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}'
```


**Response**

```json
{"jsonrpc": "2.0", "id": 1, "result": {"task": {"id": "<task-id>", "status": {"state": "TASK_STATE_COMPLETED"}}}}
```


**Errors**

JSON-RPC error codes: -32700 parse error and -32600 invalid request (HTTP 200 with an error envelope); -32601 method not found (404); -32602 invalid params; -32603 internal (500); -32001 task not found (404, also for another caller's task); -32002 task not cancelable; -32003 push notification not supported; -32004 unsupported operation (streaming, subscribe, extended card, a follow-up to a terminal task, a concurrent change); -32005 content type not supported (a file, url or raw part); -32009 version not supported (400). HTTP 401 for an unauthenticated caller.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Each caller sees only its own tasks.

Methods:

| Method | Behaviour |
|---|---|
| `SendMessage` | Requires `message.messageId` (at most 128 characters), `message.role` and a non-empty `message.parts`. `contextId` and `taskId` are optional labels (at most 128 characters). Text and data parts are accepted; data is serialised to JSON text. Returns the completed task. |
| `GetTask` | Returns one task; `historyLength` must not be negative. |
| `ListTasks` | `pageSize` defaults to 50 and is capped at 100. |
| `CancelTask` | Cancels a task that is not yet terminal. |

Task states are `TASK_STATE_SUBMITTED`, `TASK_STATE_WORKING`, `TASK_STATE_COMPLETED`, `TASK_STATE_FAILED` and `TASK_STATE_CANCELED`. The wire types come from the `a2a-lf` crate. `message.role` is `ROLE_USER` or `ROLE_AGENT`; a missing or unspecified role is -32602 `message.role is required` (`src/a2a.rs:555`). A completed task carries the stored memory receipt as an artifact and `metadata.storage` `ai-memory-inbox`.

### `GET /.well-known/agent-card.json`

<!-- src: src/handlers/a2a.rs:86 -->

**Purpose**: The daemon's A2A agent card. It is NOT public: it sits behind the same authentication as the other routes. The card URL comes from `AI_MEMORY_PUBLIC_URL`, or the daemon's own scheme and bind address; the `Host` and `X-Forwarded-Proto` headers are never consulted.

**Parameters**

None.


**Request**

```bash
curl -X GET "https://<host>:<port>/.well-known/agent-card.json" \
  -H "X-Agent-Id: <agent-id>"
```


**Response**

```json
{"name": "<agent-name>", "url": "https://<host>:<port>"}
```


**Errors**

401 for an unauthenticated request. The response carries the `A2A-Version` header.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

The card fields beyond the URL come from the `a2a-lf` crate types; the example shows only the fields this repository sets deliberately.

### `POST /api/v1/actions/{id}/transition`

<!-- src: src/handlers/coordination.rs:129 -->
<!-- src: src/handlers/coordination.rs:51 -->

**Purpose**: HTTP form of `memory_action_transition`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string (path) | yes | Action id. |
| `to` | string | yes | Target state. |
| `claimed_by` | string | no | Claiming agent. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/actions/<action-id>/transition" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"to":"claimed","claimed_by":"ai:agent-a"}'
```


**Response**

```json
{"action": {"id": "<action-id>", "state": "claimed"}}
```


**Errors**

- 400 `invalid action state: <state>`.
- 202 with `quorum_met: false` when federation quorum is not reached; the local write is NOT rolled back (ADR-0001).

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/signals`

<!-- src: src/handlers/coordination.rs:263 -->
<!-- src: src/handlers/coordination.rs:65 -->

**Purpose**: HTTP form of `memory_signal_send`. The sender is the authenticated caller and the signal is signed with the daemon keypair before insert.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `namespace` | string | yes | Namespace. |
| `subject` | string | no | Subject. |
| `to_agent` | string | no | Recipient; omit to broadcast. |
| `body` | object | no | JSON body. |
| `signal_type` | string | no | `authorize`, `notify`, `request`, `response` or `broadcast`. |
| `in_reply_to` | string | no | Signal being answered. |
| `correlation_id` | string | no | Thread id. |
| `reference_ids` | array of string | no | Related ids. |
| `ttl_secs` | integer | no | Time to live. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/signals" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"namespace":"team/alpha","to_agent":"ai:agent-b","signal_type":"request","subject":"review please"}'
```


**Response**

```json
{"id": "<signal-id>", "signal": {"id": "<signal-id>", "namespace": "team/alpha"}}
```


**Errors**

- 400 for an unknown `signal_type` (#3226).
- 202 with `quorum_met: false` when federation quorum is not reached (no rollback).

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/checkpoints/{id}/resolve`

<!-- src: src/handlers/coordination.rs:780 -->
<!-- src: src/handlers/coordination.rs:103 -->

**Purpose**: HTTP form of `memory_checkpoint_resolve`. The resolver is the node principal and the resolution is signed with the daemon's active keypair.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string (path) | yes | Checkpoint id. |
| `state` | string | yes | `resolved` or `rejected`. |
| `resolved_by` | string | no | Claim; must match the node principal. |
| `resolution` | object | no | Resolution body. |
| `resolution_note` | string | no | Note. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/checkpoints/<checkpoint-id>/resolve" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"state":"resolved","resolution_note":"approved"}'
```


**Response**

```json
{"checkpoint": {"id": "<checkpoint-id>", "state": "resolved"}, "attest_level": "<level>"}
```


**Errors**

- 400 for a malformed `resolved_by`.
- 403 `acting_identity_mismatch` when `resolved_by` differs from the node principal.
- 202 with `quorum_met: false` when federation quorum is not reached.
- Receiving peers enforce `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` (#2391).

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/capture_turn`

<!-- src: src/handlers/capture_turn.rs:111 -->

**Purpose**: HTTP form of `memory_capture_turn`, with the same body fields. Returns a write receipt.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `(body)` | object | yes | Same fields as `memory_capture_turn`. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/capture_turn" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"host_session_id":"<session-id>","host_turn_index":1,"role":"user","content":"hello"}'
```


**Response**

```json
{"memory_id": "<memory-id>", "dedup_hit": false, "layer": "L4", "agent_id": "ai:agent-a", "attest_level": "self_signed", "elapsed_ms": 4}
```


**Errors**

As `memory_capture_turn`, for example `HOST_PUBKEY_NOT_ENROLLED` for an unenrolled host key.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/share`

<!-- src: src/handlers/share.rs:50 -->
<!-- src: src/handlers/share.rs:26 -->

**Purpose**: HTTP form of `memory_share`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `source_memory_id` | string | yes | Memory to copy. |
| `target_agent_id` | string | yes | Recipient. |
| `why_trace` | string | conditional | Required when `AI_MEMORY_REQUIRE_WHY_TRACE=1`. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/share" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"source_memory_id":"<memory-id>","target_agent_id":"ai:agent-b"}'
```


**Response**

```json
{"shared_memory_id": "<memory-id>", "source_memory_id": "<memory-id>", "target_agent_id": "ai:agent-b", "from_agent_id": "ai:agent-a"}
```


**Errors**

A caller acting for another agent is refused by the identity check (#3379). An unknown source memory is `source memory <id> not found`.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/quota/status`

<!-- src: src/handlers/admin.rs:830 -->
<!-- src: src/handlers/admin.rs:816 -->

**Purpose**: HTTP form of `memory_quota_status`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `agent_id` | string | no | Must be the caller unless the caller is an admin. |
| `namespace` | string | no | Namespace filter. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/quota/status" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"ai:agent-a"}'
```


**Response**

```json
{"agent_id": "ai:agent-a", "namespace": "global", "quota": {}}
```


**Errors**

403 when a non-admin asks about another agent (#2138). Omitting `agent_id` returns the full table and is admin-gated.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/agents`

<!-- src: src/handlers/admin.rs:112 -->
<!-- src: src/handlers/routes.rs:16 -->

**Purpose**: HTTP form of `memory_agent_register`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `agent_id` | string | yes | Agent identity. |
| `agent_type` | string | yes | `human`, `system` or `ai:<name>`. |
| `capabilities` | array of string | no | Capability tags. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/agents" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"ai:agent-a","agent_type":"ai:example","capabilities":["coder"]}'
```


**Response**

```json
{"registered": true, "agent_id": "ai:agent-a", "agent_type": "ai:example", "capabilities": ["coder"]}
```


**Errors**

400 for an invalid `agent_id` or `agent_type` (`validate_agent_id`, `validate_agent_type`).

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `GET /api/v1/agents`

<!-- src: src/handlers/admin.rs:754 -->

**Purpose**: HTTP form of `memory_agent_list`. Admin only.

**Parameters**

None.


**Request**

```bash
curl -X GET "https://<host>:<port>/api/v1/agents" \
  -H "X-Agent-Id: <agent-id>"
```


**Response**

```json
{"count": 1, "agents": [{"agent_id": "ai:agent-a", "agent_type": "ai:example"}]}
```


**Errors**

403 for a non-admin caller (`require_admin`, #946).

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Admin required.

### `PUT /api/v1/agents/{id}/pubkey`

<!-- src: src/handlers/admin.rs:462 -->
<!-- src: src/handlers/routes.rs:18 -->

**Purpose**: Bind an Ed25519 public key to an agent so its writes become attributable. Needs a single-use challenge from the challenge route and a proof of possession.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string (path) | yes | Agent id. |
| `pubkey_b64` | string | yes | Ed25519 public key, 32 bytes, base64. |
| `nonce` | string | yes | Nonce from the challenge response. An empty nonce fails closed. |
| `proof_b64` | string | yes | Signature over the challenge by the matching private key. |


**Request**

```bash
curl -X PUT "https://<host>:<port>/api/v1/agents/<agent-id>/pubkey" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"pubkey_b64":"<public-key>","nonce":"<nonce>","proof_b64":"<proof>"}'
```


**Response**

```json
{"bound": true, "agent_id": "<agent-id>"}
```


**Errors**

Refusals, in gate order:

- 403 when the caller is not an admin bound to its key (the bind principal check).
- 400 `{"error": "<reason>"}` when the agent id or `pubkey_b64` fails validation.
- 403 `pubkey bind refused: binding authorization failed` for every proof failure: unknown, expired or consumed nonce, a nonce issued for another agent or key, or a bad signature. The wire does not say which check failed; the nonce is consumed either way.
- 403 with the same message when the agent already has a different key: the proof is accepted only for first bootstrap or a same-key reassertion, and a replacement key goes through the lineage succession path (`ai-memory identity succeed`).
- 500 on a storage error.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/agents/{id}/pubkey/challenge`

<!-- src: src/handlers/admin.rs:704 -->
<!-- src: src/handlers/routes.rs:23 -->

**Purpose**: Issue a single-use challenge for binding a public key.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string (path) | yes | Agent id. |
| `pubkey_b64` | string | yes | Public key about to be bound. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/agents/<agent-id>/pubkey/challenge" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"pubkey_b64":"<public-key>"}'
```


**Response**

```json
{"agent_id": "<agent-id>", "pubkey_b64": "<public-key>", "nonce": "<nonce>", "expires_at": "<rfc3339>", "transcript_b64": "<base64 transcript to sign>"}
```

The signer signs the bytes of `transcript_b64` (URL-safe base64, no padding) and sends the signature as `proof_b64` with this `nonce` to `PUT /api/v1/agents/{id}/pubkey`.


**Errors**

- 403 when the caller is not an admin bound to its key (checked first).
- 400 `{"error": "<reason>"}` when the agent id or `pubkey_b64` fails validation.
- 500 when the challenge cannot be stored.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/agents/{id}/api-key`

<!-- src: src/handlers/agent_api_key.rs:1173 -->
<!-- src: src/handlers/agent_api_key.rs:528 -->

**Purpose**: Mint a per-agent API key, or bind an operator-supplied token's digest. Admin only. The token is returned exactly once.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string (path) | yes | Registered agent id. |
| `token` | string | no | Operator-supplied token, at least 32 bytes. Absent means a fresh token is minted server-side. Only its sha256 is stored. |
| `approve_pending_id` | string | no | Apply a previously queued mint. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/agents/<agent-id>/api-key" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{}'
```


**Response**

A server-side mint (no `token` in the body) returns `token` and `note`; a bind of an operator-supplied token returns the same object without them.

```json
{"agent_id": "<agent-id>", "bound": true, "key_fingerprint": "<first-12-hex-of-sha256>", "effective": "immediately", "token": "<returned-once>", "note": "this token is returned exactly once and is never stored in raw form; only its sha256 digest is persisted. Capture it now or mint another."}
```

When governance requires a second approver the request is queued:

```json
{"agent_id": "<agent-id>", "status": "pending_approval", "pending_id": "<pending-id>", "reason": "<reason>", "empties_registry": false, "message": "<how to approve>"}
```


**Errors**

Checks run in this order. Every error body is `{"error": "<wire string>"}` unless noted.

- 403: the caller is not an admin (generic refusal).
- 400: the agent id is invalid.
- 403: the admin is not key-bound (#8535).
- 403 `credential_transport_not_confidential`: the transport is not protected (loopback or in-process TLS).
- 400 `invalid request body`: the body does not parse, or has an unknown field. The body is never echoed.
- 429 `rate_limited` with `Retry-After: 60`: more than 10 mints per 60 seconds from one admin.
- 404 `agent_not_registered`: the target agent is not registered.
- 400 `token too short` with `min_token_bytes: 32`: a supplied token shorter than 32 bytes.
- 409 `api_key_already_bound` with `key_fingerprint`: the supplied token is already bound to a different agent. The other agent is never named.
- 202: the request is queued for approval (body above).

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Admin required, over a protected transport. The response is sent with `Cache-Control: no-store`. The audit record never holds the raw token.

### `POST /api/v1/agents/{id}/api-key/revoke`

<!-- src: src/handlers/agent_api_key.rs:1435 -->
<!-- src: src/handlers/agent_api_key.rs:556 -->

**Purpose**: Revoke every API key bound to an agent, immediately or through the approval gate. Admin only. Unlike mint, revoke does not require the target to be registered.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string (path) | yes | Agent id. |
| `approve_pending_id` | string | no | Apply a previously queued revoke. The body accepts no other field. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/agents/<agent-id>/api-key/revoke" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{}'
```


**Response**

```json
{"agent_id": "<agent-id>", "revoked": true, "bindings_removed": 1, "effective": "immediately"}
```

A revoke that would remove the last enrolled key, or that governance sends for approval, is queued and answered with 202 and the same `pending_approval` object as the mint route, with `empties_registry` set when it would empty the registry.


**Errors**

- 403: the caller is not an admin, or is a header-claimed admin that is not key-bound (#8535).
- 400: the agent id is invalid.
- 400 `invalid request body`: an unknown body field or a body that does not parse.
- 409 `revoke_would_empty_registry`: an approved revoke that would now empty the enrolled registry at apply time.
- 409 `pending_action_already_decided`: the `approve_pending_id` row was already decided.
- 500: the enrolled key set could not be read; the revoke is refused rather than guessed.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Admin required. The request carries no secret.

### `GET /api/v1/pending`

<!-- src: src/handlers/governance.rs:49 -->
<!-- src: src/handlers/governance.rs:34 -->

**Purpose**: HTTP form of `memory_pending_list`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `status` | string (query) | no | Status filter. |
| `namespace` | string (query) | no | Namespace filter. |
| `limit` | integer (query) | no | Default 100, capped at 1000. |


**Request**

```bash
curl -X GET "https://<host>:<port>/api/v1/pending?status=pending" \
  -H "X-Agent-Id: <agent-id>"
```


**Response**

```json
{"count": 0, "pending": []}
```


**Errors**

403 from the identity check (#2096). Rows are post-filtered to the requester (#958).

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/pending/{id}/approve`

<!-- src: src/handlers/governance.rs:190 -->

**Purpose**: Approve a pending governance action over HTTP. Requires the approval HMAC.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string (path) | yes | Pending id. |
| `approvals` | array of object | no | Optional R40 signatures `[{"pubkey":"<b64>","signature":"<b64>"}]`. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/pending/<pending-id>/approve" \
  -H "X-Agent-Id: <approver-id>" \
  -H "X-AI-Memory-Timestamp: <epoch-seconds>" \
  -H "X-AI-Memory-Signature: sha256=<hex>" \
  -H "Content-Type: application/json" \
  --data-binary @<body-file>
```

The signature covers the exact body bytes, so the body is sent from a file with `--data-binary`: `-d` strips newlines and carriage returns and the server would then hash different bytes than the signer did.


**Response**

```json
{"approved": true, "id": "<pending-id>"}
```


**Errors**

- A non-empty body that is not JSON is refused before the HMAC is checked (#8546, #8563).
- Missing or invalid signature: refused.
- 202 while a signed quorum is unmet.
- 403 and 404 for refused or unknown rows.

**Auth**

Requires an HMAC signature: `X-AI-Memory-Signature: sha256=<hex>` and `X-AI-Memory-Timestamp: <epoch-seconds>`, plus `X-Agent-Id: <approver>`. The key is the server-wide `[hooks.subscription] hmac_secret`; when it is unset every request is refused. The signature layout is described under `POST /api/v1/approvals/{pending_id}`. Under identity enforcement the signing approver must also be the credential-bound principal (#8495).

### `POST /api/v1/pending/{id}/reject`

<!-- src: src/handlers/governance.rs:549 -->

**Purpose**: Reject a pending governance action over HTTP. Requires the approval HMAC.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `id` | string (path) | yes | Pending id. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/pending/<pending-id>/reject" \
  -H "X-Agent-Id: <approver-id>" \
  -H "X-AI-Memory-Timestamp: <epoch-seconds>" \
  -H "X-AI-Memory-Signature: sha256=<hex>" \
  -H "Content-Type: application/json" \
  --data-binary @<body-file>
```

The signature covers the exact body bytes, so the body is sent from a file with `--data-binary`: `-d` strips newlines and carriage returns and the server would then hash different bytes than the signer did.


**Response**

```json
{"rejected": true, "id": "<pending-id>"}
```


**Errors**

As approve: non-JSON body refused first, signature required, 400 for an invalid id, 403 and 404 for refused or unknown rows.

**Auth**

Requires an HMAC signature: `X-AI-Memory-Signature: sha256=<hex>` and `X-AI-Memory-Timestamp: <epoch-seconds>`, plus `X-Agent-Id: <approver>`. The key is the server-wide `[hooks.subscription] hmac_secret`; when it is unset every request is refused. The signature layout is described under `POST /api/v1/approvals/{pending_id}`. Under identity enforcement the signing approver must also be the credential-bound principal (#8495).

### `POST /api/v1/approvals/{pending_id}`

<!-- src: src/handlers/approvals.rs:572 -->
<!-- src: src/handlers/approvals.rs:62 -->

**Purpose**: The signed approval endpoint: approve or deny a pending action with an HMAC-signed request.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `pending_id` | string (path) | yes | Pending id. |
| `decision` | string | yes | `approve` or `deny`. |
| `remember` | string | no | `once` (default) or `session`. `forever` is a 400 (#3394). |
| `approvals` | array of object | no | R40 signatures `{pubkey, signature}`. |
| `X-AI-Memory-Signature` | header | yes | `sha256=<hex>`. |
| `X-AI-Memory-Timestamp` | header | yes | Unix epoch seconds, within 300 seconds in the past and 60 seconds in the future. |
| `X-Agent-Id` | header | yes | The approver. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/approvals/<pending-id>" \
  -H "X-Agent-Id: <approver-id>" \
  -H "X-AI-Memory-Timestamp: <epoch-seconds>" \
  -H "X-AI-Memory-Signature: sha256=<hex>" \
  -H "Content-Type: application/json" \
  --data-binary @<body-file>
```

The signature covers the exact body bytes, so the body is sent from a file with `--data-binary`: `-d` strips newlines and carriage returns and the server would then hash different bytes than the signer did.


**Response**

```json
{"approved": true, "id": "<pending-id>"}
```


**Signing**

`X-AI-Memory-Signature` is `sha256=` followed by the lowercase hex HMAC-SHA256 of the string `<timestamp>.POST.<n>:<pending_id>@<m>:<approver>.<body>`, where `<timestamp>` is the `X-AI-Memory-Timestamp` value, `<n>` and `<m>` are the byte lengths of the pending id and of the approver id, `<approver>` is the `X-Agent-Id` value and `<body>` is the exact request body. The HMAC key is the SHA-256 digest of the server-wide `[hooks.subscription] hmac_secret`. A signature over the older layout `<timestamp>.POST.<pending_id>.<body>` does not bind the approver and is refused with `legacy_unbound_approver` (#8495). Each signature is accepted once.

**Errors**

- 401: missing or invalid signature, no server HMAC secret, stale timestamp, or a replayed nonce (single use within 300 seconds); `legacy_unbound_approver` for a v1 signature.
- 400: invalid body, invalid id, `remember=forever`, a non-UTF-8 or repeated `X-Agent-Id` header (#9616).
- 202 `{approved: false, status: "pending", ...}` while a signed quorum is unmet.
- 403 `signed_approval_rejected` for a refused signature quorum.
- 500 `approved but execution failed` when the approved action fails to run.

**Auth**

Requires an HMAC signature: `X-AI-Memory-Signature: sha256=<hex>` and `X-AI-Memory-Timestamp: <epoch-seconds>`, plus `X-Agent-Id: <approver>`. The key is the server-wide `[hooks.subscription] hmac_secret`; when it is unset every request is refused. The signature layout is described under `POST /api/v1/approvals/{pending_id}`. Under identity enforcement the signing approver must also be the credential-bound principal (#8495).

Signature layout (version 2, #8495): HMAC-SHA256 keyed on the SHA-256 of `[hooks.subscription] hmac_secret`, over the string

```text
<timestamp>.<METHOD>.<n>:<pending_id>@<m>:<X-Agent-Id>.<body>
```

where `<n>` and `<m>` are the decimal byte lengths of `pending_id` and the approver id (#8546). The postgres backend dispatches through the storage abstraction layer (#1618).

### `GET /api/v1/approvals/stream`

<!-- src: src/handlers/approvals.rs:1159 -->

**Purpose**: Server-sent events for approval activity: `approval_requested` and `approval_decided`. Filtered to the tenant of the `X-Agent-Id` captured when the stream opened.

**Parameters**

None.


**Request**

```bash
curl -N -X GET "https://<host>:<port>/api/v1/approvals/stream" \
  -H "X-Agent-Id: <agent-id>"
```


**Response**

```text
event: approval_requested
data: {"...": "..."}

: keepalive
```


**Errors**

403 from the identity check when the stream opens (#2154). A keepalive comment is sent every 15 seconds.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Behind the API key middleware only.

### `POST /api/v1/sync/push`

<!-- src: src/handlers/federation_receive.rs:2578 -->
<!-- src: src/handlers/federation_receive.rs:2325 -->

**Purpose**: Federation: a peer pushes memories, links and deletions to this node. Used by `ai-memory sync-daemon`; not for agents.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `sender_agent_id` | string | yes | Claimed id of the pushing peer; attested against the `x-peer-id` header (#238). |
| `sender_clock` | object | no | Vector clock; used for skew detection. |
| `sender_wall_clock` | string | no | RFC 3339; observability only. |
| `sender_policy_seq` | integer | no | Governance policy sequence; a push behind the receiver's policy is refused (#1947). |
| `memories, links, deletions` | arrays | no | The data. Field details are in `SyncPushBody`. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/sync/push" \
  -H "X-Peer-Id: <peer-id>" \
  -H "Content-Type: application/json" \
  -d '{"sender_agent_id":"<peer-id>","memories":[],"links":[],"deletions":[]}'
```


**Response**

```json
{"applied": 0, "deleted": 0, "archived": 0, "restored": 0, "links_applied": 0, "pendings_applied": 0, "pending_decisions_applied": 0, "signals_applied": 0, "action_transitions_applied": 0, "checkpoints_applied": 0, "checkpoints_conflicted": 0, "namespace_meta_applied": 0, "namespace_meta_cleared": 0, "namespace_meta_refused": 0, "noop": 0, "merge_barrier_dropped": 0, "skipped": 0, "quota_refused": 0, "attestation_rejections": [], "dry_run": false, "receiver_agent_id": "<receiver-id>", "receiver_clock": {}, "durability_class": "<class>", "fsync": "<mode>"}
```

Every count is per lane. `durability_class` and `fsync` come from the write receipt (`src/write_receipt.rs`); `quorum_acks` and `quorum_n` are added when the push fanned out to a quorum. The postgres receiver also returns `unsupported_on_postgres` (0: every lane round-trips through the storage layer, #3075), `storage_backend: "postgres"` and a `note`.


**Errors**

- 400 for a malformed body (`malformed sync_push body: ...`), an invalid `sender_agent_id`, or a collection over the daemon's maximum page size (`sync_push limited to N <collection> per request`).
- 401 `x_peer_id_not_in_allowlist` when the peer is not in the allowlist.
- 429 `QUOTA_EXCEEDED` with `x-quota-reset-at` and `x-quota-limit` headers; rows applied before the refusal stay committed and are counted in `applied_before_refusal`.
- 500 `durability receipt unavailable; write may have completed` when the write landed but its receipt could not be built.
- A per-message signature failure, a peer identity mismatch or a stale policy is refused before any write.

**Auth**

Federation peer authentication: mutual TLS plus the `X-Peer-Id` cross-check, and per-message Ed25519 signatures. Returns a write receipt. See [Security](security.md).

### `GET /api/v1/sync/since`

<!-- src: src/handlers/federation_sync_since.rs:350 -->
<!-- src: src/handlers/federation_receive.rs:2546 -->

**Purpose**: Federation: a peer pulls changes made after a point in time.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `since` | string (query) | no | RFC 3339. Return rows with `updated_at` after this time; absent means a full snapshot. |
| `limit` | integer (query) | no | Default 500, clamped to the daemon's maximum page size (default 1000). |
| `peer` | string (query) | no | Peer id. |
| `after_seq` | integer (query) | no | Sequence cursor (#9082); a negative or malformed value is a 400. |


**Request**

```bash
curl "https://<host>:<port>/api/v1/sync/since?since=2026-01-01T00:00:00Z&limit=100" \
  -H "X-Peer-Id: <peer-id>"
```


**Response**

```json
{"count": 0, "limit": 100, "updated_since": "2026-01-01T00:00:00Z", "earliest_updated_at": null, "latest_updated_at": null, "next_since": null, "memories": [], "rewind_intents": [], "fleet_record_stops": [], "excluded_for_scope": 0, "excluded_for_scope_private": 0, "scope_status": "scoped"}
```

`next_since` is the cursor for the next pull. With `after_seq` the page also carries `after_seq`, `next_seq` and `seq_epoch`, and `next_since` is null. `scope_status` is `scoped`, `legacy_bypass`, or, for a refused pull that returns an empty page, `outbound_scope_deny` or `no_allowlist_default_deny`.


**Errors**

- 400 when `since` is not an RFC 3339 timestamp (the error names the `since` parameter).
- 400 when `after_seq` is negative or not a decimal integer (the error names the `after_seq` parameter).
- 400 for a malformed `X-Agent-Id` header, or when `peer` or `X-Agent-Id` names a peer other than the authenticated one.
- Refused when the request signature (over method, path and query, #1031) does not verify or the client certificate does not match `X-Peer-Id` (#2045).
- 500 on a storage error.

**Auth**

Federation peer authentication, as for `POST /api/v1/sync/push`.

### `POST /api/v1/memory_subscription_replay`

<!-- src: src/handlers/route_1111.rs:1891 -->

**Purpose**: HTTP form of `memory_subscription_replay`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `subscription_id` | string | yes | Subscription id. |
| `since` | string | yes | RFC 3339 inclusive lower bound. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/memory_subscription_replay" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"subscription_id":"<subscription-id>","since":"2026-01-01T00:00:00Z"}'
```


**Response**

```json
{"subscription_id": "<subscription-id>", "count": 0, "events": []}
```


**Errors**

403 for a subscription the caller does not own (#1115).

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/memory_subscription_dlq_list`

<!-- src: src/handlers/route_1111.rs:1929 -->

**Purpose**: HTTP form of `memory_subscription_dlq_list`.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `subscription_id` | string | no | Subscription id. |
| `limit` | integer | no | Maximum rows. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/memory_subscription_dlq_list" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"limit":50}'
```


**Response**

```json
{"count": 0, "limit": 50, "entries": []}
```


**Errors**

Non-admin callers see only their own rows (#1118).

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/memory_swarm_rewind`

<!-- src: src/handlers/swarm_rewind_http.rs:113 -->

**Purpose**: HTTP form of `memory_swarm_rewind`: the same JSON body.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `(body)` | object | yes | Same fields as `memory_swarm_rewind`. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/memory_swarm_rewind" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"to":"<root-memory-id>","dry_run":true}'
```


**Response**

```json
{"root_id": "<root-memory-id>", "dry_run": true, "descendants_total": 0}
```


**Errors**

403 for a non-admin caller. The issuer recorded in the signed event is the admin gate's resolved principal.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Admin required.

### `POST /api/v1/memory_check_agent_action`

<!-- src: src/handlers/route_1111.rs:1993 -->

**Purpose**: HTTP form of `memory_check_agent_action`. Writes one `governance.check` audit row per call.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `(body)` | object | yes | Same fields as `memory_check_agent_action`. |


**Request**

```bash
curl -X POST "https://<host>:<port>/api/v1/memory_check_agent_action" \
  -H "X-Agent-Id: <agent-id>" \
  -H "Content-Type: application/json" \
  -d '{"kind":"command","command":"ls"}'
```


**Response**

```json
{"decision": "Allow", "kind": "command", "agent_id": "ai:agent-a"}
```


**Errors**

500 when the audit row cannot be written. The handler ignores request headers.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

