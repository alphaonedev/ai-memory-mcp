---
published: false
---

# Agent-to-agent (A2A) documentation

ai-memory lets independent AI agents, of any vendor and runtime, share one memory store and coordinate through it: they message each other, hand over work, lock resources, record decisions and recover each other's context. This set documents every A2A surface. It extends the earlier integration guides ([A2A integration](../a2a-integration.md), [A2A messaging](../a2a-messaging.html), [harness integration](../a2a-harness-integration.md), [coordination](../coordination.md)); it does not replace them.

Nothing here depends on a particular vendor, terminal multiplexer, host or operating system. Hosts, paths, ports, agent ids and keys appear only as placeholders such as `<host>`, `<port>` and `<agent-id>`.

## Pages

| Page | What it covers |
|---|---|
| [MCP tools](mcp-tools.md) | The 44 agent-to-agent MCP tools, one entry each. |
| [HTTP routes](http-routes.md) | The 32 agent-to-agent HTTP routes, one entry each. |
| [CLI verbs](cli-verbs.md) | The 23 agent-to-agent CLI verbs and their 29 subcommands, one entry each. |
| [Configuration](configuration.md) | The 30 environment variables and 16 configuration keys that change A2A behaviour, one entry each. |
| [Helper tools](helper-tools.md) | The planned `tools/a2a/` helper package: transports, agent profiles, triage, configuration. |
| [Wiring any agent](howto.md) | A vendor-neutral how-to with worked examples for three runtime shapes. |
| [Security](security.md) | Signing, keys and tokens, what never goes in configuration, injection handling. |

A coverage gate, `scripts/check_a2a_docs_coverage.py`, derives the surface from source and fails when an item is not documented in these pages. Its manifest is `docs/a2a/MANIFEST.txt`; every source item that is not in the manifest is listed, with its class and reason, in `docs/a2a/EXCLUSIONS.txt`.

## Concepts

**Identity.** Every caller acts as an agent id such as `ai:agent-a`. Over HTTP the id is sent in `X-Agent-Id`; over MCP and the CLI it comes from `--agent-id` or `AI_MEMORY_AGENT_ID`. Registering an agent (`memory_agent_register`) records its type and capabilities. Binding an Ed25519 public key to the id makes its writes attributable; see [Security](security.md).

**Notify and inbox.** `memory_notify` writes a message into the recipient's inbox namespace. `memory_inbox` reads it. Messages are ordinary memories, so they are stored, searchable, signed and deduplicated by an optional idempotency key. A same-host wake hub (`ai-memory wake-hub`) and `ai-memory wake-listen` can wake a waiting agent without polling; the wake carries no message body.

**Signals.** `memory_signal_send` and its companions carry typed coordination messages (`authorize`, `notify`, `request`, `response`, `broadcast`) with threads, acknowledgements and a time to live. Use signals for protocol traffic between agents and notify for human-readable messages.

**Subscriptions.** `memory_subscribe` registers a webhook for memory events. Deliveries are signed with an HMAC. Failed deliveries are kept in a dead-letter list and can be replayed.

**Leases.** `memory_lease_acquire`, `renew`, `release` and `get` give one agent exclusive use of a named resource for a bounded time.

**Actions and routines.** Actions form a dependency graph of tasks with states and a claim (`memory_action_*`). Routines are repeatable plans (`memory_routine_*`) that can be frozen if they are found to be unsafe.

**Checkpoints.** `memory_checkpoint_*` records a point where work waits for a decision. A resolution is signed and can be verified later.

**Governance.** `memory_check_agent_action` asks whether an action is allowed. Actions that need approval become pending items, listed and decided with `memory_pending_*`, `ai-memory pending` or the signed approval endpoint.

**Sharing and recovery.** `memory_share` copies a memory to another agent. `memory_capture_turn` and `ai-memory watch` record conversation turns so another agent can pick up the thread. `memory_swarm_rewind` marks everything derived from a bad root so it can be excluded, reversibly.

**Federation.** Peers replicate with `ai-memory sync-daemon` and the `sync/push` and `sync/since` routes. These are node-to-node and use mutual TLS and per-message signatures, not agent credentials.

**The A2A protocol endpoint.** `POST /api/v1/a2a` speaks JSON-RPC 2.0 so that external A2A clients can send a message to this daemon and read the task. It is separate from the inbox API and delivers into the same inbox.

## Which interface should I use?

- An agent with an MCP client uses the MCP tools. They need no network setup beyond the MCP server entry.
- A script, a hook or an agent with no MCP client uses the CLI verbs, for example `ai-memory notify` to send and `ai-memory inbox --wait` to receive.
- A remote service or another node uses the HTTP routes.

All three reach the same storage and the same checks.

## Reading an entry

Each reference entry has the same six parts: Purpose, Parameters, Request, Response, Errors and Auth. Examples are minimal and use placeholders. Where this release's code is the only description of a field, the entry says so rather than inventing detail. A comment beside each entry, invisible on the rendered page, names the source file and line the entry was written from.
