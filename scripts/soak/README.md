# 100-Agent Concurrent Soak Harness (`v1.0.4` Patch 4)

Stdlib-only Python 3.12 harness driving `N` (default `100`) concurrent distinct
AI NHI agents (`soak-nhi-000` .. `soak-nhi-099`) against a live `ai-memory`
daemon (SQLite WAL or PostgreSQL/enterprise-fed).

## Hygiene Guarantees

- **Zero `/tmp` / `tmpfs` / `ramfs`:** `--work-dir`, `--output`, `--report-md`,
  `--db`, `--ca-cert`, `--client-cert`, `--client-key`, `--api-key-file`, and
  `--attest-pool` fail closed via prefix list, `/proc/self/mountinfo`, and
  Linux `statfs` (`TMPFS_MAGIC`/`RAMFS_MAGIC`) plus symlink-target checks.
- **Zero credentials on argv:** API keys load only from owner-only (`0600`)
  `--api-key-file` or `AI_MEMORY_API_KEY`. PostgreSQL URLs are refused on child
  `verify-signed-events-chain` argv.
- **TLS 1.2+ verified by default (optional mTLS):** HTTPS targets enforce
  `CERT_REQUIRED` + hostname checks (`--ca-cert`, `--client-cert`,
  `--client-key` pre-validated before threads spawn); plaintext `http://` is
  restricted to loopback hosts.
- **Pre-signed `#10040` writes:** `--attest-pool` validates `signature`,
  `created_at`, and `agent_id` (top-level or `metadata.agent_id`), consumes raw
  JSONL bodies verbatim once each, and never blind-retries signed POSTs.
- **Live child PID leak check:** tracks spawned subprocesses and scans
  `/proc/<pid>/task/*/children` on teardown.

## Usage

Fast local self-test (no daemon required):

```bash
python3 -I scripts/soak/run_100_agent_soak.py \
  --self-test \
  --work-dir .local-runs/soak-self-test
```

CI smoke (60 s, 100 agents, SQLite WAL + full signature chain verification):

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
  --key-dir <daemon-key-dir> \
  --audit-pubkey <base64-ed25519-audit-pubkey> \
  --require-chain-check \
  --work-dir .local-runs/soak-ci \
  --output .local-runs/soak-ci/report.json \
  --report-md .local-runs/soak-ci/report.md
```

Release soak (1 h, 100 agents, PostgreSQL enterprise-fed over HTTPS/mTLS):

```bash
python3 -I scripts/soak/run_100_agent_soak.py \
  --base-url https://memory.internal:8443 \
  --backend postgres \
  --ca-cert <ca-pem-path> \
  --client-cert <client-cert-pem> \
  --client-key <owner-only-client-key-pem> \
  --api-key-file <owner-only-key-file> \
  --attest-pool <presigned-bodies.jsonl> \
  --agents 100 \
  --duration-secs 3600 \
  --work-dir <disk-backed-dir> \
  --output <disk-backed-dir>/report.json \
  --report-md <disk-backed-dir>/report.md
```
