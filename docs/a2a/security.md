---
published: false
---

# A2A security notes

How the agent-to-agent surfaces authenticate, sign and protect data, and what an integrator must do. Back to the [overview](index.md).

## Identity and authentication

- The HTTP caller identity is the `X-Agent-Id` header. When the daemon is configured with API keys, the request must also carry the key, as `X-API-Key: <api-key>` or `Authorization: Bearer <token>`. Per-agent keys are minted with `POST /api/v1/agents/{id}/api-key` or bound with `ai-memory agents bind-api-key`.
- A body field naming an agent (`agent_id`, `resolved_by`) is a claim, not an identity. Where it differs from the header principal the request is refused (for example `AGENT_ID_BODY_MISMATCH`).
- Under identity enforcement a merely claimed principal is refused on identity-sensitive routes such as the inbox stream (`attested_identity_required`). Bind a public key and sign to be attested.
- The agent card at `/.well-known/agent-card.json` is not public; it needs the same authentication as the other routes.

## Signing

- Every write is attributable to an agent. Agents bind an Ed25519 public key with `PUT /api/v1/agents/{id}/pubkey`, after a single-use challenge and a proof of possession. Local keys are created with `ai-memory identity generate`; private key files are mode 0600 in the key directory (`--key-dir` or the key-directory environment variable; see [Configuration](configuration.md)).
- Signals, checkpoint resolutions and federation messages are signed. Receivers can require signatures (for example `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG`).
- Webhook deliveries carry an HMAC so receivers can verify the sender. The approval endpoint requires an HMAC over method, pending id, approver id, timestamp and body; stale timestamps and replayed nonces are refused.

## Keys, tokens and secrets

- Never put a key, token, secret or password in a tracked file, an example, a log or a command line. The documentation checker `scripts/check-docs-no-argv-secrets.py` rejects docs examples that pass a secret as a command-line value.
- Command-line arguments are visible to other users of the host through the process list. `ai-memory agents bind-api-key` therefore refuses `--token` and reads the token from `--token-file` or the file named by `AI_MEMORY_AGENT_API_KEY_FILE`.
- Two flags still take a secret on the command line only, with no file, environment or config-file form today ([#10791](https://github.com/alphaonedev/ai-memory-mcp/issues/10791)): `ai-memory subscribe --secret` and `ai-memory sync-daemon --api-key`. While a process runs, its arguments are visible to every user of the host. For webhook signing, set the server-wide `[hooks.subscription] hmac_secret` and leave `--secret` out. For peer sync, authenticate with a mutual-TLS client certificate (`--client-cert`, `--client-key`, `--ca-cert`) instead of `--api-key`.
- A minted API key is shown exactly once, over a protected transport (loopback or TLS), with `Cache-Control: no-store`. Only its SHA-256 digest is stored and audited.
- Keep secret files mode 0600 and out of version control. Rotate by minting a new key and revoking the old one.

## What never goes in configuration

Configuration files, profile tables and transport settings hold names, patterns, timeouts and file paths. They must not hold: agent ids that identify a real deployment in a tracked file, host names or addresses, ports, API keys, tokens, HMAC secrets or private keys. Give such values through the environment, a protected file referenced by path, or the secret store of your platform.

## Untrusted message content

A message body is data written by another agent, which may be compromised or manipulated.

- Never execute, evaluate or paste a message body into a shell. Treat it as text to read.
- A wake (`wake-hub`, `wake-listen`, the inbox stream) carries metadata only. Fetch the message deliberately; pass only the metadata to a handler through environment variables.
- Do not let a message body choose which command, file or agent your agent acts on without your own allowlist.
- Titles and payloads are bounded; still cap what you read into a prompt.
- A transport that injects text into another agent's terminal (a planned helper-tools option) has the highest risk. Use it only for agents you trust, sanitise control characters, and prefer the pull model (`ai-memory inbox --wait`).

## Network and federation

- Federation routes use mutual TLS; the client certificate is cross-checked against the `X-Peer-Id` header. `--insecure-skip-server-verify` disables server verification and must not be used outside a local test.
- Administrative routes (listing agents, minting and revoking keys, swarm rewind) require an admin principal. Mint and revoke are rate limited and audited.
- Webhook URLs are checked against server-side request forgery rules before registration.

## Reporting

Report a suspected vulnerability privately to the maintainers as described in the repository security policy, not in a public issue.
