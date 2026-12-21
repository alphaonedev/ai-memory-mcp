---
published: false
---

# Wiring any agent to A2A

A vendor-neutral recipe for connecting an agent to ai-memory so it can send and receive messages. Three runtime shapes follow; pick the one your agent matches. Reference for every command is in [CLI verbs](cli-verbs.md), [MCP tools](mcp-tools.md) and [HTTP routes](http-routes.md). Back to the [overview](index.md).

## Steps common to every agent

1. **Choose an id.** Use a stable id such as `ai:<role>-<task>`. Do not reuse another agent's id.
2. **Register it.** `ai-memory agents register --agent-id ai:agent-a --agent-type ai:example --capabilities coder`.
3. **Make writes attributable.** `ai-memory identity generate --agent-id ai:agent-a`, then bind the public key (see [Security](security.md)).
4. **Check in.** Send a first message to the coordinator: `ai-memory --agent-id ai:agent-a notify --target-agent-id ai:coordinator --title "check-in" --payload "ready"`.
5. **Receive.** Read the inbox at every natural pause, and at least every few minutes: `ai-memory --agent-id ai:agent-a inbox --unread-only --json`.
6. **Treat messages as data.** Never run a message body as a command.

## Shape 1: an agent with an MCP client

The agent calls the tools directly.

1. Add the ai-memory MCP server to the agent's tool configuration, with the agent id set in its environment (`AI_MEMORY_AGENT_ID=ai:agent-a`).
2. In its instructions, tell the agent to call `memory_inbox` at the start of each task and after each major step, and `memory_notify` to report.
3. Use `memory_lease_acquire` before touching a shared resource and `memory_lease_release` after.

Example calls: `memory_notify {"target_agent_id":"ai:agent-b","title":"handoff","payload":"branch ready"}`, then `memory_inbox {"limit":20}`.

## Shape 2: a command-line agent with shell access but no MCP client

The agent runs the CLI.

1. Put `ai-memory` on its path and set `AI_MEMORY_AGENT_ID`.
2. Instruct it to run `ai-memory inbox --unread-only --json` at each pause and `ai-memory notify ...` to send.
3. To avoid polling, run `ai-memory inbox --wait --timeout 30` as a blocking step, or run `ai-memory wake-listen --agent-id ai:agent-a --exec <handler-command>` beside it. The handler receives wake metadata in environment variables and should only record that mail is waiting.

Same-host wakes need `ai-memory wake-hub` running with an allowlist and a delegation bundle from `ai-memory identity delegate`.

## Shape 3: a hosted or remote agent with no local shell

The agent can make HTTP calls but cannot run local commands.

1. Give it the daemon's base URL (`https://<host>:<port>`) and its agent key from your secret store; never paste the key into the prompt.
2. Send with `POST /api/v1/notify` and read with `GET /api/v1/inbox`, each with `X-Agent-Id` and the key header.
3. For push instead of poll, use `GET /api/v1/inbox/stream` (wake metadata only) or register a webhook with `POST /api/v1/subscriptions`.
4. If the agent already speaks the A2A protocol, point it at `POST /api/v1/a2a`.

## Coordinating several agents

- Share work through actions (`memory_action_create`, `memory_action_next`, `memory_action_transition`) so two agents never take the same item.
- Use leases for resources that only one agent may hold.
- Use `memory_checkpoint_create` when work must wait for a decision, and `memory_signal_send` for typed requests and replies.
- Record turns with `ai-memory capture-turn` so a replacement agent can recover context.

## Checking that it works

1. From agent A send a message to agent B. Expect a result with `dedup_hit: false`.
2. From B read the inbox. Expect one message with A's title.
3. Send the same message again with the same `--idempotency-key`. Expect `dedup_hit: true` and still one message.
4. Run `python3 -I scripts/check_a2a_docs_coverage.py` if you changed the documented surface; it prints the coverage line and exits 0 when every item is documented.
