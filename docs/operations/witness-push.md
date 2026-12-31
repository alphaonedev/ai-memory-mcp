# Off-Box Scheduled Witness Push (`ai-memory witness push`)

> **Issue:** `#10841` (`v1.1.0`) — Tier 1A / Tier 1B / Tier 2 workstation tamper-evident head-anchor pushing without full multi-host federation.

## Why Off-Box Witness Push Matters

On a single-host workstation (Tier 1A/1B or Tier 2 multi-bot), sibling processes sharing the same OS user could theoretically overwrite, truncate, or replace `ai-memory.db` (including `signed_events`) without leaving an on-disk trace.

`ai-memory witness push` packages the live database's signed `signed_events` chain head into a compact, hash-chained, Ed25519-signed anchor record:

```json
{
  "version": 1,
  "chain_head_seq": 42,
  "head_hash": "<64-hex-sha256>",
  "prev_anchor_hash": "<64-hex-sha256-of-prior-anchor-or-zeros>",
  "signed_at": 1767000000,
  "node_id": "workstation-01",
  "db_id": "<genesis-derived-db-id>",
  "signer_pubkey": "<url-safe-no-pad-base64-ed25519-pubkey>",
  "ed25519_sig": "<url-safe-no-pad-base64-ed25519-signature>"
}
```

When pushed periodically to an **append-only or off-box read-only sink** that local bots cannot rewrite (e.g., an NFS/SSHFS append-only mount, read-only backup volume, or HTTPS witness receiver with object-lock/append-only storage), silent rollback, deletion, history rewrite, or wipe-and-reinit becomes **provably detectable** via `ai-memory witness verify`.

---

## CLI Usage

### 1. Push to an Append-Only File / Mounted Directory Sink (Air-Gapped or Read-Only Mount)

Append to `<DIR>/witness-anchors.jsonl` (creates `0700` dir / `0600` file, fsynced):

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db witness push \
  --sink-dir /mnt/witness-ro-append/workstation-01 \
  --node-id workstation-01 \
  --json
```

Dry-run (build, sign, and validate without writing or sending):

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db witness push \
  --sink-file /mnt/witness-ro-append/anchors.jsonl \
  --dry-run --json
```

### 2. Push to an Off-Box HTTPS Webhook Sink (SSRF/TLS Guarded)

Secrets are **never** accepted on CLI `argv`. Provide bearer credentials via a `0600` file (`--bearer-token-file`) or the `AI_MEMORY_WITNESS_BEARER_TOKEN` environment variable. Create the token file with mode `0600`, populate it with your operator bearer token (single line), and push:

```bash
install -m 0600 /dev/null /etc/ai-memory/witness-bearer.token
```

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db witness push \
  --sink-url https://witness.example.com/v1/anchors \
  --bearer-token-file /etc/ai-memory/witness-bearer.token \
  --state-file /var/lib/ai-memory/witness-state.json \
  --node-id workstation-01 \
  --json
```

Security properties enforced by `witness push`:
- **Fail-closed on empty or tampered `signed_events`:** refuses if `chain_head_seq == 0` or if local chain verification fails.
- **Fail-closed on missing signing key:** refuses to emit unsigned anchors. Uses enrolled witness custody key (`AI_MEMORY_WITNESS_KEY_DIR`) first, else the installed daemon signing key.
- **Fail-closed on rollback/divergence:** refuses if the live DB head sequence fell behind or diverged from the prior anchor.
- **SSRF & TLS hardening on `--sink-url`:** strictly `https://` only, RFC1918/ULA/CGNAT/link-local/metadata IPs unconditionally refused, DNS-pinned `reqwest` client with redirects and proxies disabled, optional `--ca-cert <PEM>` for private PKI.
- **PostgreSQL 19 parity:** pass `--store-url postgres://...` (or set `AI_MEMORY_STORE_URL` / `AI_MEMORY_POSTGRES_URL`) on a `--features sal-postgres` binary.

### 3. Verify Off-Box Witness Anchors Against the Live Database

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db witness verify \
  --sink-dir /mnt/witness-ro-append/workstation-01 \
  --pubkey "$PINNED_WITNESS_PUBKEY_B64" \
  --json
```

Exit codes:
- `0` — `intact`: every off-box anchor signature and `prev_anchor_hash` link verified against the pinned verifying key, local `signed_events` chain is intact, `db_id` matches, and the live DB row at `highest_anchored_seq` matches `highest_anchored_hash`.
- `1` — `rollback_detected`, `tampered`, or `unverifiable` (fail closed).

---

## Hardened systemd Service & Timer Recipe (Zero `/tmp`, Least Privilege)

> **Hardening guarantees:** zero `/tmp` or `tmpfs` usage (all state stays under `/var/lib/ai-memory`), `0600` token file, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateDevices=yes`, `MemoryDenyWriteExecute=yes`, least-privilege service account.

### `/etc/systemd/system/ai-memory-witness-push.service`

```ini
[Unit]
Description=ai-memory off-box witness head-anchor push (#10841)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=ai-memory
Group=ai-memory

# Disk-backed scratch root only — never /tmp or tmpfs
Environment=TMPDIR=/var/lib/ai-memory/scratch
Environment=AI_MEMORY_NO_CONFIG=0
WorkingDirectory=/var/lib/ai-memory

ExecStart=/usr/local/bin/ai-memory \
  --db /var/lib/ai-memory/ai-memory.db \
  witness push \
  --sink-url https://witness.example.com/v1/anchors \
  --bearer-token-file /etc/ai-memory/witness-bearer.token \
  --state-file /var/lib/ai-memory/witness-state.json \
  --node-id %H \
  --json

# Least-privilege filesystem & kernel sandboxing
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
UMask=0077
ReadOnlyPaths=/etc/ai-memory/witness-bearer.token
ReadWritePaths=/var/lib/ai-memory
CapabilityBoundingSet=
AmbientCapabilities=
```

### `/etc/systemd/system/ai-memory-witness-push.timer`

```ini
[Unit]
Description=Periodic off-box witness push for ai-memory every 15 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
RandomizedDelaySec=60s
Persistent=true

[Install]
WantedBy=timers.target
```

Enable and verify:

```bash
sudo mkdir -p /var/lib/ai-memory/scratch
sudo chown -R ai-memory:ai-memory /var/lib/ai-memory
sudo chmod 0700 /var/lib/ai-memory /var/lib/ai-memory/scratch
sudo chmod 0600 /etc/ai-memory/witness-bearer.token
sudo chown ai-memory:ai-memory /etc/ai-memory/witness-bearer.token

sudo systemctl daemon-reload
sudo systemctl enable --now ai-memory-witness-push.timer
sudo systemctl start ai-memory-witness-push.service
sudo journalctl -u ai-memory-witness-push.service -n 20 --no-pager
```

---

## Hardened Cron Recipe (macOS / Non-systemd Hosts)

Keep the token in a `0600` file (never inline in the crontab!) and set a disk-backed `TMPDIR`:

```cron
SHELL=/bin/sh
PATH=/usr/local/bin:/usr/bin:/bin
TMPDIR=/var/lib/ai-memory/scratch

# Every 15 minutes: push signed head anchor to mounted append-only sink
*/15 * * * * /usr/local/bin/ai-memory --db /var/lib/ai-memory/ai-memory.db witness push --sink-dir /mnt/witness-ro-append/workstation-01 --node-id workstation-01 --json >> /var/lib/ai-memory/logs/witness-push.log 2>&1
```

For HTTPS webhook mode in cron:

```cron
*/15 * * * * /usr/local/bin/ai-memory --db /var/lib/ai-memory/ai-memory.db witness push --sink-url https://witness.example.com/v1/anchors --bearer-token-file /etc/ai-memory/witness-bearer.token --state-file /var/lib/ai-memory/witness-state.json --node-id workstation-01 --json >> /var/lib/ai-memory/logs/witness-push.log 2>&1
```

---

## Rollback Detection Drill (Operator Verification)

1. Push a signed anchor with `ai-memory witness push --sink-file <SINK> --json` and record `signer_pubkey`.
2. Copy `ai-memory.db` to a backup snapshot.
3. Perform new writes (advancing `signed_events.sequence`) and run `ai-memory witness push --sink-file <SINK> --json` again.
4. Restore the older backup over `ai-memory.db` (simulating a silent rollback).
5. Run `ai-memory witness verify --sink-file <SINK> --pubkey <SIGNER_PUBKEY> --json`.
6. Confirm exit code `1` and `"status": "rollback_detected"` naming `chain_head_seq_rollback`.
