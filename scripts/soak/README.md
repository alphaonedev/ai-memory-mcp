# 100-Agent Concurrent Soak Harness (`v1.0.4` Patch 4)

Stdlib-only Python 3.12 harness driving `N` (default `100`) concurrent distinct
AI NHI agents (`ai:soak-000@example.invalid` .. `ai:soak-099@example.invalid`)
against a live `ai-memory` daemon (SQLite WAL or PostgreSQL/enterprise-fed).

## Hygiene Guarantees

- **Zero `/tmp` / `tmpfs`:** `--work-dir` is mandatory and fails closed if it
  (or its resolved path) lies under `/tmp`, `/var/tmp`, `/private/tmp`,
  `/dev/shm`, or `/run`.
- **Zero credentials on argv:** API keys load only from `--api-key-file` or
  `AI_MEMORY_API_KEY`.
- **TLS verified by default:** HTTPS targets require valid certificates
  (`--ca-cert` supported); plaintext `http://` is restricted to loopback hosts.
- **Pre-signed `#10040` writes:** `--attest-pool` replays raw JSONL bodies
  verbatim once each so driver signing never pollutes server latency.

## Usage

Fast local self-test (no daemon required):

```bash
python3 -I scripts/soak/run_100_agent_soak.py \
  --self-test \
  --work-dir .local-runs/soak-self-test
```

CI smoke (60 s, 100 agents, SQLite WAL + chain verification):

```bash
python3 -I scripts/soak/run_100_agent_soak.py \
  --base-url http://127.0.0.1:8080 \
  --backend sqlite \
  --agents 100 \
  --duration-secs 60 \
  --api-key-file <owner-only-key-file> \
  --server-pid <daemon-pid> \
  --ai-memory-bin target/release/ai-memory \
  --db <work-dir>/soak.db \
  --require-chain-check \
  --work-dir .local-runs/soak-ci \
  --output .local-runs/soak-ci/report.json \
  --report-md .local-runs/soak-ci/report.md
```

Release soak (1 h, 100 agents, PostgreSQL enterprise-fed over HTTPS):

```bash
python3 -I scripts/soak/run_100_agent_soak.py \
  --base-url https://memory.internal:8443 \
  --backend postgres \
  --ca-cert <ca-pem-path> \
  --api-key-file <owner-only-key-file> \
  --attest-pool <presigned-bodies.jsonl> \
  --agents 100 \
  --duration-secs 3600 \
  --work-dir <disk-backed-dir> \
  --output <disk-backed-dir>/report.json \
  --report-md <disk-backed-dir>/report.md
```
