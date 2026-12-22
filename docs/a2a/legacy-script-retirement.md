# Legacy Ad-Hoc A2A Script Retirement & Migration Guide

Status: **Retired / Deprecated** in `v1.1.0` (`#10813` Wave 3B; closes `#10784`, `#10795`, `#10804`).

None of the ad-hoc fleet scripts listed below were merged into `ai-memory-mcp`; they lived outside this repository as untracked or per-agent Python/shell helpers with polling loops and duplicated argument handling. All callers must migrate to the first-party, tested `ai-memory a2a` CLI or the official SDKs.

> **Repository scripts kept live:** `scripts/render-a2a-integration.py` and `scripts/test/test_a2a_integration_3636.py` remain active CI/documentation generators and are **not** deprecated.

## Migration Table

| Retired Ad-Hoc Script | Issue | Replacement (`ai-memory a2a` CLI) | Notes |
| --- | --- | --- | --- |
| `a2a_lane.py send` | `#10784`, `#10804` | `ai-memory a2a send --to <agent> --body-file <path> --api-key-file <path>` | Zero secrets or bodies on argv; also supports `--stdin` |
| `send_file.py`, `send_verified.py` | `#10784`, `#10804` | `ai-memory a2a send --body-file <path> --thread <ctx> --api-key-file <path>` | Enforces CV-A2 attestation header & strict Ed25519 verification |
| `a2a-deliver-since.sh`, `a2a-deliver-jev.py`, `a2a-notify-zsg.py` | `#10804` | `ai-memory a2a send --stdin --api-key-file <path>` | Replaces untracked shell sender copies |
| `inbox-read.py`, `inbox-read-zsg.py`, `a2a_inbox_poll_once.py` | `#10784`, `#10795` | `ai-memory a2a inbox --since-seq <n> [--unread-only] --json` | Backed by content-free `a2a_delivery_events` (`v110`) |
| `a2a_inbox_watcher.py` | `#10795` | `ai-memory a2a watch --since-seq <n> [--once] --api-key-file <path>` | Sub-10ms local SSE push (`GET /api/v1/a2a/stream`), `Last-Event-ID` replay + `lagged` detection |
| Ad-hoc ack helpers | `#10784` | `ai-memory a2a ack --id <task_id> [--json]` | Appends `message_acknowledged` delivery event |
| Ad-hoc card curls | `#10792` | `ai-memory a2a card [--url <url>] [--extended] [--pubkey-b64 <b64>]` | Fetches public leak-free JCS+JWS card or authenticated `GetExtendedAgentCard` |

## SDK Equivalents

- **Rust:** `ai-memory-a2a` (wire types, JCS+JWS, CV-A2 attestation), `ai-memory-http::a2a::stream` (Tier 1 SSE), and optional feature `a2a-grpc` (`ai-memory-http::a2a::grpc::A2aGrpcClient`, Tier 2 gRPC over mTLS).
- **Python SDK:** `sdk/python/` (HTTP `POST /api/v1/a2a` + `GET /api/v1/a2a/stream` with `Last-Event-ID` cursor).
- **TypeScript SDK:** `sdk/typescript/` (HTTP `POST /api/v1/a2a` + `GET /api/v1/a2a/stream` with `Last-Event-ID` cursor).
