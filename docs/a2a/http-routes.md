# A2A HTTP routes reference

Every HTTP route of the agent-to-agent family. Placeholders in angle brackets (`<host>`, `<port>`, `<agent-id>`) stand for values you supply; no real host, key or token appears in these pages. See [MCP tools](mcp-tools.md), [CLI verbs](cli-verbs.md) and [Security](security.md).

### `POST /api/v1/notify`

<!-- src: src/handlers/subscriptions.rs:150 (handler), src/handlers/subscriptions.rs:76 (NotifyBody) -->

**Purpose**: HTTP form of `memory_notify`: deliver a message to another agent's inbox.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `target_agent_id` | string | yes | Recipient. |
| `title` | string | yes | Subject. |
| `payload` | string | one of | Body. `content` is accepted as an alias; one of the two is required. |
| `priority` | integer | no | Clamped to 1..=10. |
| `tier` | string | no | `short`, `mid` or `long`. |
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
{"id": "<memory-id>", "from": "ai:agent-a", "to": "ai:agent-b", "namespace": "_messages/ai:agent-b", "tier": "mid", "delivered_at": "<rfc3339>", "title": "build finished", "dedup_hit": false}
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

<!-- src: src/handlers/hook_subscribers.rs:44 (handler), src/handlers/hook_subscribers.rs:35 (InboxQuery) -->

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
{"agent_id": "ai:agent-a", "namespace": "_messages/ai:agent-a", "count": 0, "unread_count": 0, "unread_only": false, "messages": []}
```


**Errors**

- 403 when the query `agent_id` names another agent (identity check runs first, #2096).
- 500 on a storage error.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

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

<!-- src: src/handlers/subscriptions.rs:457 (handler), src/handlers/subscriptions.rs:436 (SubscribeBody) -->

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
  -d '{"url":"https://hooks.example.invalid/ai-memory","events":"*","secret":"<hmac-secret>"}'
```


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

<!-- src: src/handlers/subscriptions.rs:798 (handler), src/handlers/subscriptions.rs:788 (UnsubscribeQuery) -->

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

<!-- src: src/handlers/subscriptions.rs:1043 (handler), src/handlers/subscriptions.rs:1038 (ListSubscriptionsQuery) -->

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

<!-- src: src/handlers/a2a.rs:95 (handler), src/a2a.rs (protocol layer) -->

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

Task states are `TASK_STATE_SUBMITTED`, `TASK_STATE_WORKING`, `TASK_STATE_COMPLETED`, `TASK_STATE_FAILED` and `TASK_STATE_CANCELED`. The wire types come from the `a2a-lf` crate. The exact `role` enum spelling is defined by that crate; check a live response before relying on the example above.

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

<!-- src: src/handlers/coordination.rs:129 (handler), src/handlers/coordination.rs:51 (ActionTransitionRequest) -->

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

<!-- src: src/handlers/coordination.rs:263 (handler), src/handlers/coordination.rs:65 (SendSignalRequest) -->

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

<!-- src: src/handlers/coordination.rs:780 (handler), src/handlers/coordination.rs:103 (CheckpointResolveHttpRequest) -->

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

<!-- src: src/handlers/share.rs:50 (handler), src/handlers/share.rs:26 (ShareBody) -->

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

<!-- src: src/handlers/admin.rs:830 (handler), src/handlers/admin.rs:816 (QuotaStatusBody) -->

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

<!-- src: src/handlers/admin.rs:112 (handler), src/handlers/namespace.rs:1281 (RegisterAgentBody) -->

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

<!-- src: src/handlers/admin.rs:462 (handler), src/handlers/namespace.rs:1244 (BindAgentPubkeyBody) -->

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

Refusals, in gate order: the caller must be a valid bind principal, then input validation, then the proof gate. The proof is accepted only for first bootstrap or a same-key reassertion; a different replacement key goes through the lineage succession path (`ai-memory identity succeed`). The response field names are defined in `src/handlers/admin.rs`; confirm against a live response.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/agents/{id}/pubkey/challenge`

<!-- src: src/handlers/admin.rs:704 (handler), src/handlers/namespace.rs:1275 (BindAgentPubkeyChallengeBody) -->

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
{"nonce": "<nonce>", "challenge": "<challenge>"}
```


**Errors**

The bind principal is checked first. The response field names are defined in `src/handlers/admin.rs`; confirm against a live response.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)).

### `POST /api/v1/agents/{id}/api-key`

<!-- src: src/handlers/agent_api_key.rs:1173 (handler), src/handlers/agent_api_key.rs:528 (MintApiKeyBody) -->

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

```json
{"agent_id": "<agent-id>", "token": "<returned-once>"}
```


**Errors**

Checks run in this order: admin (generic 403); agent id validity (400); key-bound admin (#8535); a confidential transport, meaning loopback or in-process TLS (403 `TRANSPORT_REFUSAL`); body parse (an unknown field gives 400); rate limit of 10 per 60 seconds per admin (429 with `Retry-After: 60`); the target must be registered (404 `TARGET_NOT_REGISTERED`); a supplied token shorter than 32 bytes (400 `TOKEN_TOO_SHORT` with `min_token_bytes`). When governance requires approval the request is queued and 202 is returned.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Admin required, over a confidential transport. The response is sent with `Cache-Control: no-store`. The audit record never holds the raw token. The exact response field names are set in `src/handlers/agent_api_key.rs`.

### `POST /api/v1/agents/{id}/api-key/revoke`

<!-- src: src/handlers/agent_api_key.rs:1435 (handler), src/handlers/agent_api_key.rs:556 (RevokeApiKeyBody) -->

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
{"agent_id": "<agent-id>", "revoked": true}
```


**Errors**

The agent id is validated first; an unknown body field is a 400; a non-admin is refused. A header-claimed admin is not verified (#8535). The exact response field names are set in `src/handlers/agent_api_key.rs`.

**Auth**

Send `X-Agent-Id: <agent-id>` for the caller identity. When the daemon runs with an API key, also send it as `X-API-Key: <api-key>` or `Authorization: Bearer <token>` (placeholders only; see [Security](security.md)). Admin required. The request carries no secret.

### `GET /api/v1/pending`

<!-- src: src/handlers/governance.rs:49 (handler), src/handlers/governance.rs:34 (PendingListQuery) -->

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

<!-- src: src/handlers/governance.rs:190 (handler) -->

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
  -d '{}'
```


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

<!-- src: src/handlers/governance.rs:549 (handler) -->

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
  -d '{}'
```


**Response**

```json
{"rejected": true, "id": "<pending-id>"}
```


**Errors**

As approve: non-JSON body refused first, signature required, 400 for an invalid id, 403 and 404 for refused or unknown rows.

**Auth**

Requires an HMAC signature: `X-AI-Memory-Signature: sha256=<hex>` and `X-AI-Memory-Timestamp: <epoch-seconds>`, plus `X-Agent-Id: <approver>`. The key is the server-wide `[hooks.subscription] hmac_secret`; when it is unset every request is refused. The signature layout is described under `POST /api/v1/approvals/{pending_id}`. Under identity enforcement the signing approver must also be the credential-bound principal (#8495).

### `POST /api/v1/approvals/{pending_id}`

<!-- src: src/handlers/approvals.rs:572 (handler), src/handlers/approvals.rs:62 (ApprovalRequestBody) -->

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
  -d '{"decision":"approve","remember":"once"}'
```


**Response**

```json
{"approved": true, "id": "<pending-id>"}
```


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

<!-- src: src/handlers/federation_receive.rs:2578 (handler), :2325 (SyncPushBody) -->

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
{"applied": 0}
```


**Errors**

Per-message signature failure, a peer identity mismatch or a stale policy is refused. The postgres receiver reports `unsupported_on_postgres` counts for the collections it does not apply. The response keys are set by `sync_push_write`; confirm against a live response.

**Auth**

Federation peer authentication: mutual TLS plus the `X-Peer-Id` cross-check, and per-message Ed25519 signatures. Returns a write receipt. See [Security](security.md).

### `GET /api/v1/sync/since`

<!-- src: src/handlers/federation_sync_since.rs:350 (handler), src/handlers/federation_receive.rs:2546 (SyncSinceQuery) -->

**Purpose**: Federation: a peer pulls changes made after a point in time.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `since` | string (query) | yes | Return rows with `updated_at` after this time. |
| `limit` | integer (query) | no | Default 500. |
| `peer` | string (query) | no | Peer id. |
| `after_seq` | integer (query) | no | Sequence cursor (#9082); a negative or malformed value is a 400. |


**Request**

```bash
curl "https://<host>:<port>/api/v1/sync/since?since=2026-01-01T00:00:00Z&limit=100" \
  -H "X-Peer-Id: <peer-id>"
```


**Response**

```json
{"memories": [], "links": []}
```


**Errors**

400 for a bad `after_seq`. The request signature covers method, path and query (#1031); the client certificate is cross-checked against `X-Peer-Id` (#2045). The response keys are set in `federation_sync_since.rs`; confirm against a live response.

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

