---
published: false
---

# A2A helper tools

> **Status: planned interface.** The helper tools are being moved into this repository as a Python package, `tools/a2a/`, by issue #10784 (a separate change). Until that package and its `tools/a2a/README.md` merge, this page describes the agreed design and is not a reference for shipped behaviour. The coverage gate will require one documented section per helper tool as soon as helper tools appear in the manifest. The built-in surfaces in the [reference pages](index.md) are available today and are the supported way to send and receive.

Back to the [overview](index.md).

## What the helpers are for

Agents that run inside a terminal or a hosted runtime often cannot call MCP tools unprompted. The helpers close that gap: they notice that a message has arrived, decide whether the agent is ready, and hand the message over. They add no storage or signing of their own; every send and read goes through the `ai-memory` CLI or HTTP API documented in this set.

The bash sender used previously is replaced by `ai-memory notify` ([CLI verbs](cli-verbs.md)).

## Design rules

1. **No deployment values in tracked source.** No host name, path, agent id, address, port, key or token appears in the package or its tests. Everything comes from configuration or the environment.
2. **No vendor, multiplexer or host dependence.** Delivery goes through a `Transport` interface. Agent behaviour comes from a profile table, not code.
3. **Fail safe.** If the optional triage step is unavailable or unsure, the message is delivered.
4. **Documented and gated.** Every helper tool has a section here and in the manifest, and the coverage gate fails when one is added without it.

## Configuration

The package reads one configuration file whose path is given by an argument or by an environment variable. Planned keys are listed below as a design table; names may change before the package merges, and the package README is authoritative once it exists.

| Key | Meaning |
|---|---|
| `agent_id` | The id this helper acts as. Not tracked in source; supplied per deployment. |
| `transport` | Which transport to use: `tmux-local`, `tmux-ssh`, `file-channel`, `stdout` or `webhook`. |
| `profile` | Name of the agent profile to apply. |
| `poll_interval` | Backstop poll in seconds. Must not exceed the 60 seconds the wake plane allows. |
| `triage` | Optional: command that classifies a message as `deliver` or `hold`. Absent means deliver everything. |
| `profiles` | The profile table (below), or a path to a file that holds it. |

Secrets are never keys of this file. See [Security](security.md).

## Transports

A transport is a small object with three operations:

| Operation | Contract |
|---|---|
| `send(text)` | Put the text in front of the agent. Returns success or a reason for failure. |
| `is_idle()` | True when the agent is ready for input. Unknown counts as not idle, and the caller retries with a bound. |
| `capture()` | Return the recent output of the agent, for idle detection and diagnostics. |

Planned implementations:

| Transport | Delivers by | Notes |
|---|---|---|
| `tmux-local` | Typing into a local terminal multiplexer pane. | Needs the multiplexer on the same host. |
| `tmux-ssh` | The same, through a remote shell. | The remote address comes from configuration; keys come from the usual agent forwarding, never from this package. |
| `file-channel` | Appending to a file the agent watches. | Works for any runtime that can read a file. |
| `stdout` | Printing to standard output. | For a supervising process that forwards the text itself. |
| `webhook` | An HTTPS call to a URL from configuration. | Sign the call; never put the secret in the URL. |

To add a transport, implement the three operations, register it by name, and add a test that fakes the underlying channel. Keep the transport free of ai-memory logic: it moves text, nothing else.

## Agent profiles

A profile describes one kind of agent so the helper can tell when to deliver. It is data, loaded from configuration:

| Field | Meaning |
|---|---|
| `name` | Profile name. |
| `busy_patterns` | Regular expressions that, when they match the captured output, mean the agent is working. |
| `prompt_patterns` | Regular expressions that mean the agent is waiting for input. |
| `submit` | How to submit text after sending it (for example a key name). |
| `settle_seconds` | How long output must be quiet before the agent counts as idle. |

Rules for authoring a profile: patterns must be anchored and bounded so they cannot cost more than linear time on the captured text; an unmatched capture means not idle; test the profile against recorded captures of your agent in both states.

## Triage hook

The optional triage step receives message metadata and returns `deliver` or `hold`. It must never block delivery for long: on a timeout, an error or an unclear answer the helper delivers. Triage is for reducing noise, not for security decisions.

## Planned tools

The package is expected to provide a watcher that waits for wakes and delivers, a one-shot sender, and a status check. Their names and options will be documented here, one section each, when the package merges.
