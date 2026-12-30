---
layout: doc
---
# ai-memory enterprise audit trail

PR-5 of issue [#487](https://github.com/alphaonedev/ai-memory-mcp/issues/487).
A turnkey, enterprise-class security audit trail and operational
logging facility for AI memory activity across every AI agent that
talks to ai-memory.

This is the **operator** doc: how to turn it on, what it does, how to
ship the lines into your SIEM, and how the regulatory mappings line
up. The **developer** schema reference lives in
[`audit-schema.md`](./audit-schema.html).

---

## At a glance

| Subsystem | Default | Purpose |
|---|---|---|
| Operational logs (`tracing::*` → file) | OFF | Capture every `tracing::info!` / `tracing::warn!` / `tracing::error!` to a rotating on-disk file. Suitable for Splunk / Datadog / Elastic / Loki ingestion. |
| Security audit trail | OFF | One hash-chained, tamper-evident JSON line per memory mutation. SIEM-grade evidence for SOC2 / HIPAA / GDPR / FedRAMP. |
| Forensic governance log | ON | Signed, hash-chained integrity rows and screened governance decision rows (keyed commitments, never request content). See [Forensic governance JSONL](#forensic-governance-jsonl). |

The first two are **default-OFF for privacy** and write nothing to disk
without a deliberate config opt-in. The forensic governance log is always
on: it is the record of what agents were allowed and refused, and it
carries identities, outcomes and commitments rather than content (#3647).

---

## Quickstart

```toml
# ~/.config/ai-memory/config.toml

[logging]
enabled = true
path = "~/.local/state/ai-memory/logs/"
max_files = 30
retention_days = 90
structured = true                 # JSON lines for SIEM ingest
level = "info"

[audit]
enabled = true
path = "~/.local/state/ai-memory/audit/"
schema_version = 1
redact_content = true
hash_chain = true                 # mandatory; an explicit `false` REFUSES boot
attestation_cadence_minutes = 60  # RESERVED — parsed, resolved, drives nothing
append_only = true

[audit.compliance.soc2]
applied = true
retention_days = 730
attestation_cadence_minutes = 60  # RESERVED — see below
```

> **`attestation_cadence_minutes` is RESERVED, not implemented.** The knob
> parses and resolves (including the compliance-preset overrides), but the
> periodic `CHECKPOINT.sig` attestation marker it would drive **does not
> exist**: `src/audit.rs` states it "is **NOT** yet implemented: no emission
> code exists and `effective_attestation_cadence_minutes` … has no production
> consumer." An audit-enabled daemon emits a one-shot operator WARN
> (`target: audit.attestation`) saying exactly that. Do not cite this knob as
> an anti-truncation or continuous-monitoring control. `retention_days` **is**
> live (`AuditConfig::effective_retention_days`, consumed by
> `ai-memory logs purge`).
>
> `hash_chain = false` is refused outright at init rather than silently
> ignored — the cross-row chain is mandatory and cannot be disabled.

Restart the daemon (or any new CLI invocation picks up the new
config). Verify:

```bash
ai-memory audit path                    # prints resolved log path
ai-memory store --title 'hello' --content 'world'
ai-memory audit tail --lines 5          # shows the store event
ai-memory audit verify                  # exits 0 on intact chain
```

---

## Forensic governance JSONL

The daily `forensic-YYYY-MM-DD.jsonl` files sit next to the flat audit log.
They hold one Ed25519-signed, hash-chained stream carrying two classes of
row (#3647).

**Both row classes are written whenever the sink is up, and the sink starts
on every boot.** `audit.enabled` governs the flat audit trail, not this log.
Integrity rows are the content-free evidence that `verify-audit-trail` and
restore forensics depend on:

- the #1850 truncation watermark (a `signed_events` head sequence and hash);
- #1946 open-time rollback evidence (head counts);
- the #3199 unverified-restore record (outcome, a fixed reason, and the
  snapshot and target paths, with any credential-shaped span masked).

**Governance decision rows are written by default, screened.** A decision
nobody wrote down cannot be investigated, so the content is screened and the
record is kept. They cover agent-action verdicts, admin operations,
approvals, archive/purge, namespace standards and capability grants. Every
row keeps its timestamp, actor, outcome, action kind, rule ID, chain link and
signature. The payload is built through a closed type, and no emitter can
put free-form text or request content into it:

- An agent action (command, working directory, path, host, process
  arguments, custom payload, read query) and the rule's reason reach the row
  only as `content_mac`. That is an HMAC-SHA256 over the same
  `{action, decision}` object `signed_events` hashes for `governance.check`,
  keyed with an HKDF derivation of the daemon's signing key.
  `sensitive_fields: "hash_only"` marks those rows. This holds for allow,
  refuse, warn and escalate alike.
- Other free text (reasons, error messages, memory titles) is written as the
  same kind of commitment.
- Identifiers (ids, namespaces, agent ids, public keys) are written as-is
  only when they are identifier-shaped and carry no credential. The same
  check runs on `actor`, `decision` and `rule_id` at the sink. Anything else
  becomes a commitment.
- With no daemon signing key there is no secret to key the commitment, so it
  is written as `withheld:unsigned`. An unkeyed hash of a short command could
  be confirmed by guessing.

A commitment lets whoever holds the daemon key confirm a row against content
they already have (`governance::audit::forensic_commitment`). Anyone without
the key cannot test guesses against it. It is not encryption, and it proves
nothing to someone who does not hold the content.

Commitments are **deterministic** under one daemon key: identical content
gives an identical `content_mac`. An operator can therefore see that the same
command was refused twice, or by two agents, without learning what it was.
That is intended; do not "fix" it by salting the commitment.

Setting `audit.redact_content = false` asks for plaintext retention, which is
not supported. It is ignored with a boot diagnostic; decision rows are still
written, as commitments.

Existing signed logs are not rewritten and still verify. Consumers that read
action details or free-text reasons from `payload` must switch to the
identity and outcome fields and the commitment.

## What gets audited

The wire `action` vocabulary is the `AuditAction` enum in `src/audit.rs` —
**14 values**, exactly these strings and no others. A SIEM parser should be
built against this set:

| Wire value | Meaning | Emitted today? |
|---|---|---|
| `store` | new memory written | yes |
| `update` | existing memory modified | yes |
| `delete` | memory deleted / tombstoned | yes |
| `recall` | read access — **one event per query**, target `"*"` for list-style ops | yes |
| `link` | typed link written | yes |
| `promote` | tier promotion | yes |
| `forget` | explicit forget | yes |
| `consolidate` | consolidation | yes |
| `export` | bulk export | **no producer at v1.0.0 — reserved** |
| `import` | bulk import | **no producer at v1.0.0 — reserved** |
| `approve` | governance approval | yes |
| `reject` | governance rejection | yes |
| `session_boot` | `ai-memory boot` invocation (an agent's first turn) | yes |
| `capture_lag` | L1 capture-nag: an agent crossed the consecutive-non-capture-tool-call threshold without a write (#1389 / #1398). Informational, `outcome = allow` | yes |

Three corrections a SIEM integrator needs, stated plainly:

- **There is no `search`, `list`, or `get` action.** The `memory_search`,
  `memory_list`, `memory_get`, `memory_recall` and `memory_session_start` MCP
  tools all emit `recall`. A parser keyed on `search` / `list` / `get` will
  match nothing.
- **`capture_lag` is on the wire and was previously undocumented.** A parser
  built against the older 13-value list meets it and fails to classify it.
- **`export` and `import` are enum variants with no production emission site
  at v1.0.0.** They are reserved; a bulk export or import produces no audit
  line today.

**Emission surfaces, honestly.** Read-access (`recall`) events come from the
**MCP stdio dispatch layer only** (`src/mcp/mod.rs`) — the HTTP read routes
(`GET /api/v1/memories`, `/memories/search`, `/recall`, `GET /memories/{id}`)
emit **no** line to this file. HTTP emits `store`, `delete`, `link`,
`approve`, `reject` (and the federation receive path emits `store`); the CLI
emits `store`, `update`, `delete`, and `session_boot`. The in-DB `signed_events`
chain has its own, differently-scoped read coverage and its own honest gap
statement — see [`audit-trail-coverage.md`](./audit-trail-coverage.html).

Each event captures:

- **Who.** Resolved NHI agent_id + synthesis source (`mcp_client_info`, `http_header`, `host_fallback`, …) so a SIEM can trace claims back to the transport.
- **What.** Action + outcome (`allow | deny | error | pending`).
- **Where.** Memory id (or `*`), namespace, title (advisory label only — **never content**), tier, scope.
- **How.** Auth context for HTTP-originated events (peer IP, mTLS fingerprint, hashed API key id). Stdio (CLI / MCP) emissions omit auth entirely.
- **When.** RFC3339 UTC timestamp + per-process monotonic sequence number.
- **Tamper-evidence.** `prev_hash` + `self_hash` form a sha256 chain; verify with `ai-memory audit verify`.

## What is NEVER audited

- `memory.content` (the secret payload). The schema has no content
  field. `redact_content = true` is the only supported v1 mode.
- Raw API keys, raw mTLS private keys, raw passwords.
- Free-form caller-supplied strings outside the documented fields.

---

## Threat model

| Adversary | Defense |
|---|---|
| Local attacker edits one line | `self_hash` recomputation fails on `audit verify`; precise line number surfaces |
| Local attacker inserts a forged line | The next line's `prev_hash` no longer matches the inserted line's `self_hash` |
| Local attacker deletes one line | The line after the deletion has a `prev_hash` from a now-gone source line |
| Local attacker truncates the tail of `audit.log` | **Not detected by this file's chain.** Truncation leaves the surviving prefix internally consistent, so `audit verify` reports OK. There is no `CHECKPOINT.sig` marker: it is **RESERVED and not implemented** (`src/audit.rs` — "no emission code exists"), and the daemon says so in a one-shot WARN. The control for this threat is **real-time off-host shipping** to an immutable SIEM (row below); the SIEM's copy is what bounds how much tail can be silently discarded. The substrate's separate in-DB `signed_events` chain has its own, implemented anti-truncation anchor — next two rows. |
| Root attacker rewrites the entire file | **Not defended.** Ship the lines off-host to an immutable SIEM in real time. The on-host chain still cross-checks the SIEM record. |
| Attacker truncates the tail of the in-DB `signed_events` chain | **Detected** (#1850). `ai-memory verify-audit-trail` compares the surviving `MAX(sequence)` against the head sequence recorded in the off-table forensic watermark; an in-DB head below the anchored head is `TruncationCheck::Detected` (dirty, non-zero exit). With no anchor enrolled the verdict **withholds** (`Unknown`) rather than emitting a false all-clear. |
| Attacker rewrites the whole `signed_events` suffix at the **same length** (recomputed `prev_hash`, equal row count — the chain walk and the sequence-only checks read clean) | **Detected** (#1873 / #2202). The verifier recomputes `SHA-256(canonical_chain_bytes(row))` of the surviving row **at the anchored sequence** and compares it against the watermark's `head_canonical_hash` / the K1-pinned, signature-verified witness dual-head hash whenever `anchored_seq <= db_head` → `HeadHashCheck::Mismatch` (dirty). **Residual, by design:** `canonical_chain_bytes` deliberately excludes `prev_hash`, so the anchor binds only the **anchored row** — an interior / mid-suffix rewrite **below** it that leaves that row's own columns intact, and a rewrite of the up-to-63 (`WATERMARK_INTERVAL` − 1) un-anchored rows **above** the last watermark, are **NOT** caught by the in-DB verdicts. `AI_MEMORY_LOG_SINK=syslog` off-host shipping (or a future rolling/accumulator hash committing the whole prefix) is the residual-closing control. |
| Process crashes mid-write | A short or interrupted write can leave a malformed final JSONL record; `audit verify` reports the malformed/broken chain. `O_APPEND` prevents file-offset races but does not make an arbitrarily sized JSON line atomic. Use one writer process per audit file; separate processes are not chain-serialized. |
| Attacker rolls back the whole DB **file** to an earlier snapshot | **[#1946 A1, v1.0.0]** Detected at the next `db::open` by the OPEN-TIME rollback-evidence head check: the surviving `signed_events` head is compared against the witness-signed OFF-TABLE `head-anchor.log` high-water on the `AI_MEMORY_WITNESS_KEY_DIR` mount (an on-host sibling the DB rollback does not touch). A head below the K1-pinned anchor high-water, with no operator sanction, is a `RollbackCheck::Evidence` verdict (loud WARN + signed `audit.rollback_evidence` row; refuses the open under `AI_MEMORY_REQUIRE_ROLLBACK_CHECK`). A legitimate DR restore is distinguished from an attack ONLY by an operator-signed `audit restore-attest --sign` sanction. ⚠️ **tamper-EVIDENCE, not tamper-PROOF** — see the honest-limit note below. |

> **⚠️ Honest limit of the rollback-evidence anchor (#1946 A1, ESTIMABLE not
> ATTESTABLE).** In the OSS build the off-table head-anchor lives on the same
> host as the DB. An **imaged-disk attacker** who snapshots the whole host —
> DB file *and* the sibling `head-anchor.log` together — rolls both back in
> lockstep and defeats the check with zero evidence. The control is
> tamper-**evidence** against a DB-file-only rollback (a naive
> `DELETE`/restore-just-the-`.db`), **not** tamper-**proof** against a
> whole-host snapshot. Genuine whole-host resistance requires a hardware
> monotonic counter (TPM2 NV — the `tpm2-nv` rollback-counter source is
> reserved-when-present in the wire format, format only in OSS) or an
> **off-host** anchor. Every verdict degrades to `Unknown` (WITHHOLD) rather
> than ever emitting a false all-clear, and the default posture emits evidence
> and continues (no self-DOS on a legitimate DR restore).

The append-only OS flag (`chflags +UF_APPEND` on BSD/macOS,
`FS_IOC_SETFLAGS +FS_APPEND_FL` on Linux) is **best-effort defense in
depth**. The hash chain is the load-bearing tamper-evidence.

---

## Log directory resolution

End users can set the operational-log directory **and** the audit-log
directory at every layer of the configuration stack. This is a
**user-mandated** addendum to PR-5 — operators always retain control
over where logs land regardless of how `ai-memory` was installed or
launched.

### Precedence (highest wins)

| Priority | Layer | Operational logs | Audit log |
|---:|---|---|---|
| 1 | **CLI flag** | `ai-memory logs --log-dir <PATH> …` | `ai-memory audit --audit-dir <PATH> …` |
| 2 | **Environment variable** | `AI_MEMORY_LOG_DIR` | `AI_MEMORY_AUDIT_DIR` |
| 3 | **`config.toml`** | `[logging] path = "…"` | `[audit] path = "…"` |
| 4 | **Platform default** | per-OS table below | per-OS table below |

The resolver also recognises an `INVOCATION_ID` environment variable
(set by `systemd` for unit-managed processes). When present *and*
`/var/log/ai-memory/` is writable, the platform-default branch picks
`/var/log/ai-memory/` instead of the per-user XDG path. This lets a
`systemd` service with `LogsDirectory=ai-memory` write logs to the
canonical system path without any extra configuration.

`AI_MEMORY_LOG_DIR` and `AI_MEMORY_AUDIT_DIR` are read with
`std::env::var_os`, so non-UTF-8 paths on Windows pass through to
`PathBuf` unchanged.

### Platform defaults

| OS | Operational logs | Audit log |
|---|---|---|
| **Linux** (and BSD / illumos / other Unix) | `${XDG_STATE_HOME:-$HOME/.local/state}/ai-memory/logs/` | `${XDG_STATE_HOME:-$HOME/.local/state}/ai-memory/audit/` |
| **macOS** | `~/Library/Logs/ai-memory/` | `~/Library/Logs/ai-memory/audit/` |
| **systemd-managed daemon** (any OS, `INVOCATION_ID` set, `/var/log/ai-memory/` writable) | `/var/log/ai-memory/logs/` | `/var/log/ai-memory/audit/` |

### Worked examples

**Laptop dev (no config — accept the default).**

```bash
$ ai-memory audit path
/Users/alice/Library/Logs/ai-memory/audit/audit.log

$ ai-memory logs tail --lines 5
# tails ~/Library/Logs/ai-memory/ai-memory.log.YYYY-MM-DD
```

**Docker container with a host-mounted log volume.** Mount the host
directory into a stable container path, then point `ai-memory` at it
with `AI_MEMORY_LOG_DIR` so the env-injected path wins over any
baked-in `config.toml`:

```bash
docker run -d \
  -v /var/log/ai-memory-host:/var/log/ai-memory \
  -e AI_MEMORY_LOG_DIR=/var/log/ai-memory/logs \
  -e AI_MEMORY_AUDIT_DIR=/var/log/ai-memory/audit \
  ghcr.io/alphaonedev/ai-memory:1.0.2
```

**Kubernetes pod with `emptyDir` volume.** Project the volume into
`/var/log/ai-memory/` and point both env vars at the matching
subdirectories. Use a sidecar log shipper (Promtail, Filebeat,
Fluentbit) to forward both streams off-pod before termination.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: ai-memory
spec:
  containers:
    - name: ai-memory
      image: ghcr.io/alphaonedev/ai-memory:1.0.2
      env:
        - name: AI_MEMORY_LOG_DIR
          value: /var/log/ai-memory/logs
        - name: AI_MEMORY_AUDIT_DIR
          value: /var/log/ai-memory/audit
      volumeMounts:
        - name: ai-memory-logs
          mountPath: /var/log/ai-memory
  volumes:
    - name: ai-memory-logs
      emptyDir: {}
```

**systemd unit with `LogsDirectory=`.** systemd creates and chowns the
directory to the unit's `User=`; `ai-memory` auto-detects via
`INVOCATION_ID` and lands logs in `/var/log/ai-memory/`:

```ini
[Service]
ExecStart=/usr/local/bin/ai-memory serve
User=ai-memory
LogsDirectory=ai-memory
LogsDirectoryMode=0700
```

No env vars or `config.toml` paths required — the platform-default
branch picks `/var/log/ai-memory/` because `INVOCATION_ID` is set and
the directory is writable.

**Override at the CLI for a one-off run** (debugging, audit forensics):

```bash
ai-memory audit --audit-dir /tmp/ai-memory-forensics verify
ai-memory logs --log-dir /tmp/ai-memory-debug tail --follow
```

### Security guard: no world-writable directories

The resolver **refuses** to write to a directory whose Unix permissions
include the world-writable bit (`mode & 0o002 != 0`). World-writable
log destinations are a pivot target — any local user could append
forged events, truncate the chain, or replace files atomically. The
error message names the resolution layer that landed there so the
operator can fix the right config:

```
Error: log directory /tmp/foo is world-writable (mode 0777); refusing
for security. Resolved via: CLI flag (--log-dir / --audit-dir).
Pick a non-world-writable directory and re-run.
```

When `ai-memory` creates the directory itself, it applies mode `0700`
on Unix. On Windows the default ACL (Authenticated Users only) is
sufficient.

---

## Operator CLI

### `ai-memory audit verify`

Walks the audit log, recomputes every line's `self_hash`, asserts each
`prev_hash` matches the prior line's `self_hash`, and (#4021) checks that no
`sequence` number is missing between two lines. Exits:

- `0` — chain intact and no event missing (`"status":"ok"`), or every
  missing range acknowledged (`"status":"ok_acknowledged_gaps"`)
- `2` — chain broken (precise line + failure kind printed), or an
  unacknowledged sequence gap (`"kind":"SequenceGap"`)
- non-zero with anyhow context — I/O error

```bash
$ ai-memory audit verify
audit verify OK: 1428 line(s) verified at /home/op/.local/state/ai-memory/audit/audit.log

$ ai-memory audit verify --json
{"status":"ok","total_lines":1428,"gaps":[],"gap_count":0,"unmatched_acknowledgements":[],"path":"…/audit.log"}

$ ai-memory audit verify   # after a tamper
audit verify FAIL at line 203: SelfHash — self_hash mismatch: stored=ab…, recomputed=cd…

$ ai-memory audit verify   # after a write failure lost one event
audit verify FAIL: 1 audit event(s) missing: sequence gap(s) 812-812. These events were
sequenced but never written, most likely a failed write (see ai_memory_audit_write_failures_total).
If the loss is known and accepted, re-run with --acknowledge-gaps 812-812
```

**Sequence gaps (#4021).** An event is numbered before it is written, so an
event lost to a failed write (a full disk, a revoked permission; see
§"Detecting a trail that stopped recording") leaves a missing `sequence`
range while the hash chain stays intact. `verify` therefore fails on a gap, as
its own kind (`SequenceGap`, "events missing"), never with the tamper
wording. The HEAD of the trail is checked too (#4191): every trail `verify`
accepts starts at the genesis anchor, which is sequence 0, so a first line
above sequence 1 means the events before it were numbered and lost (the disk
was already full, or the permission already gone, when the trail started).
Those are reported as the gap `1..=first-1`, and a first line with sequence 0
fails as `Sequence`.

Once the loss is understood, acknowledge the exact ranges verify printed:
`ai-memory audit verify --acknowledge-gaps 812-812,1040-1043`. A gap passes
only if it EQUALS a listed range. A range that merely contains it does not
count, so an acknowledgement can never become a blanket pass, and any later
gap fails again. A listed range that matches no gap is reported on stderr, so
a stale acknowledgement left in a cron line stays visible.

**A write that fails part-way leaves no glued line (#4211).** A record and its
newline go out as one buffer through one write. When the write fails
part-way (a disk that fills mid-record writes some bytes, then reports
ENOSPC), the bytes it left are removed: every ai-memory writer holds an
exclusive lock on the trail around each append, and the leftover is
truncated only when it is provably that write's own (a prefix of the record
it was writing), and only AFTER the lost event's number is durable in the
high-water mark (#4298). The trail is then exactly as it was, and the lost
event is an ordinary gap. A crash at any point of this path cannot hide the
loss: before the mark is written the partial record is still on disk (verify
fails and a restart refuses the torn tail); after it, the mark names the
lost number. If the mark cannot be written, the bytes are not removed at all
(they stay as a `TornRecord`, below). If only the newline was missing, the line is finished and
the event was not lost at all.

When the leftover cannot be removed (the append-only OS flag set by
`append_only_hint` refuses truncation; on macOS that is the default), the next
record starts its own line instead of being glued onto it, and `verify`
reports the leftover as `TornRecord`: never clean and not acknowledgeable,
but the chain is checked ACROSS it (the next record must chain to the one
before the torn line), so every later record is still verified and the lost
event is still reported as a gap. An unparseable line that the chain does NOT
pass around (a record replaced by garbage, or garbage at the end of the file)
is still the `Parse` failure it always was.

**A loss at the tail before a restart is a gap too (#4086).** A restart used
to resume numbering from the last event WRITTEN, so the numbers of events lost
after that write were reused and no gap ever appeared. The trail now keeps a
sequence high-water mark next to it (`audit.log.seq`, one fixed-width number).
When a write fails, the lost event's number is recorded there, durably, before
the failure is reported; the record is an in-place overwrite of bytes the file
already owns, so it still works on the full disk that lost the event. A
restart resumes from the larger of the trail's last sequence and the mark,
prints the lost range on stderr, and never reuses those numbers. `verify`
reports numbers the mark holds past the last written line as a gap even before
the next event is written, and a later event turns them into an ordinary
interior gap. That includes an EMPTY trail: if every event was lost (a disk
full from the first write), the file has no lines and the mark holds N, and
`verify` reports the gap 1..=N instead of reading clean.

**The mark is written AHEAD of every append (#4299).** Each event's number is
written to the mark (in place, no fsync) before the event is appended, under
the trail's exclusive lock, and made durable (fdatasync) only if the write
fails. So a process that dies after numbering an event and before writing it
(a kill, an OOM, a panic, even with the disk full on the first byte) leaves
that number on disk, and `verify` reports it as a gap; after an ordinary
write the mark simply equals the last line. The write-ahead is not fsynced
because the trail lines are not fsynced either: the mark is exactly as
durable as the lines it guards, and a per-event fsync would stall every audited
operation. `verify` takes a shared lock on the trail, so a write in progress
(mark already ahead, line not yet written) is waited out, never reported as a
gap. If the write-ahead itself fails, the event is still written (the event
matters more than its index) and stderr says so.

The mark adds no boot refusal on a full disk. An existing mark is updated in
place at start-up, and only when its value changes; only a missing mark is
created through a temp file and a rename. Start-up needs no new file once the
mark exists, as before #4086.

A mark that exists but cannot be read, or holds anything but one in-range
number, is refused: `init` fails (so the daemon refuses to boot, #3651) and
`verify` fails, because the trail can no longer tell whether events were
lost. After investigating, remove the file to accept that; the next start
recreates it from the trail. A missing mark (a new trail, or one written before
#4086) is simply created.

Remaining limits:

- **Power loss.** Neither the trail lines nor the write-ahead mark are
  fsynced per event (the mark is fsynced only when a write fails). A power
  loss or kernel crash can therefore drop the newest lines AND the mark's
  record of them together, and `verify` then reads clean for those events.
  Every PROCESS crash is covered: the write-ahead (#4299) is in the kernel
  before the append, and a failed write's loss is made durable before any
  bytes are removed (#4298).
- If the write-ahead itself fails (the mark cannot be written, which stderr
  reports) AND that event's append then fails on its first byte AND the
  process dies before the failure path records the loss, nothing records
  the lost number.
- **Custody of the mark.** `audit.log.seq` is NOT signed and not chained; it
  has exactly the custody of the trail (the same directory, the same
  permissions). Deleting it, or rolling it back together with the trail's
  tail, HIDES a tail loss: the loss is then indistinguishable from a trail
  that simply ended there, and `verify` reads clean. The mark protects against
  OPERATIONAL loss, like the acknowledgement below, not against anyone who
  can write the audit directory. Keep the directory writable only by the
  daemon's user, and ship the trail off-host (below) for evidence that
  survives the host.

**Honest limit.** The acknowledgement is a flag, not a signed record. On a
hostile host, whoever can rewrite the trail (renumber the lines, recompute
the chain) can also edit the cron line. Gap detection protects the trail
against OPERATIONAL loss, not against an attacker with write access; that is
the job of the signed `signed_events` chain and the off-host tiers below.

### `ai-memory audit tail`

Print recent events, optionally filtered:

```bash
ai-memory audit tail --lines 100 --action store
ai-memory audit tail --namespace finance --format json | jq .
ai-memory audit tail --actor 'ai:claude-code@laptop'
```

### `ai-memory audit path`

Prints the resolved audit log path. Convenient for SIEM ingestion
configuration scripts. Honours the same `--audit-dir <PATH>` override
as every other `ai-memory audit` subcommand, so you can point at an
ad-hoc location for one-off inspection:

```bash
ai-memory audit --audit-dir /var/lib/forensics/2026-04-30 path
```

### `ai-memory audit restore-attest [--sign]`

**[#1946 A1, v1.0.0]** The **sanctioned-restore ceremony**. After a
legitimate disaster-recovery restore of the DB from an earlier snapshot,
the surviving `signed_events` head is BELOW the witness-signed off-table
`head-anchor.log` high-water — byte-identical to an attack rollback, so
the open-time rollback check would flag `RollbackCheck::Evidence`. This
command records ONE **operator-signed** `audit.restore_sanctioned` event
committing `{old_head, new_head, gap, timestamp}` to the off-table
sanction log on the `AI_MEMORY_WITNESS_KEY_DIR` mount. The open-time
check treats a matching, operator-signature-verified sanction as
**clearing** the evidence for that DR window. The operator signature
(custody-separate from the daemon and witness keys, never on
DB-writable disk) is the **only** discriminator between a sanctioned DR
restore and an attack.

```bash
# Dry-run: preview the {old_head, new_head, gap} it WOULD attest.
ai-memory audit restore-attest

# Emit the operator-signed sanction (loads the operator key from
# --key-dir / AI_MEMORY_KEY_DIR).
ai-memory audit restore-attest --sign
```

### `ai-memory audit re-anchor [--json]`

**[#2004 / #2217 / #10521]** The **crypto-agility re-anchor ceremony** for
**both SQLite and PostgreSQL `signed_events` chains**. Per-record post-quantum
signatures are forbidden (spec §2.4 — arithmetically incompatible with endpoint
budgets), so PQ strength binds at **checkpoint granularity**: this
command countersigns the CURRENT `signed_events` chain head — "the
new-suite key has seen prior head `H` at sequence `N`" — under the
selected suite (`--suite ed25519`, `--suite mldsa87`, or
`--suite hybrid-ed25519-mldsa87`, using the FROZEN `re-anchor/v1` format),
and persists it as a signed `re_anchor` checkpoint. Enabling a stronger / PQ
suite on a live corpus causes **zero** write failures and **zero** record
rewrites, and every pre-break record stays attributable across the suite
boundary. Monotonic anti-downgrade refuses re-anchoring back to a weaker suite
(`suite_downgrade_refused`).

> **Backend parity (`#2217`):** pass `--store-url postgres://...` (or set
> `AI_MEMORY_STORE_URL_FILE` / `AI_MEMORY_STORE_URL`) to run the ceremony
> directly against the PostgreSQL `signed_events` chain
> (`chain postgres:signed_events` via `PostgresStore::pg_emit_reanchor_ceremony`),
> with full pre-countersign verification and persisted PG read-back checks.
> Without a PostgreSQL store URL, the verb operates on the local SQLite chain
> (`chain sqlite:signed_events`). Explicit `--db` conflicts with a PostgreSQL
> store URL fail closed.

The countersignature is produced by the **distinct off-daemon
audit-witness custody key** (the same K1-pinnable custody as the #1822
witness anchor; `--suite mldsa87` and `--suite hybrid-ed25519-mldsa87`
additionally require `audit-witness.mldsa87.{pub,priv}` with zero silent
fallback). With no witness custody enrolled (`AI_MEMORY_WITNESS_KEY_DIR`)
it is an explicit `skipped` no-op — but an **enrolled key that fails to load**
(corrupt / half-enrolled / public-only custody, or absent ML-DSA-87 custody
for a PQ suite) is a ceremony **failure** (exit 1, reason
`witness_key_unloadable`), never a silent skip. The persisted anchor is
**reloaded from the database** and self-verified via the read-back path
(K1-pinned to `AI_MEMORY_WITNESS_PUBKEY` and, for PQ suites,
`AI_MEMORY_WITNESS_MLDSA87_PUBKEY`) so the operator sees the true persisted
round-trip, not just a write.

SQLite Ed25519 or ML-DSA-87 re-anchor:

```bash
ai-memory audit re-anchor --suite mldsa87 --json
```

PostgreSQL 19 re-anchor twin (`#2217`):

```bash
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/pg-url \
  ai-memory audit re-anchor --suite mldsa87 --json
```

### `ai-memory logs tail [--follow]`

Tail and (optionally) stream operational logs. `--follow` prints every
line appended after the tail pass exactly once and survives log rotation:
when a newer log file appears it drains the old one and continues with the
new one, and a truncated file (shrunk, or rewritten so the bytes before the
read position changed) or a replaced file (new inode, detected on unix only)
is re-read from the start with a note on stderr. On platforms without inode
identity a rename-and-recreate is detected by comparing the bytes before
the read position with the file now at the path (a replacement whose bytes
there are identical, or one seen before any byte was read, is not told
apart). A newer log file that cannot be opened is reported once on stderr
and the old file keeps being followed until the newer one is readable. Accepts the global
`--log-dir <PATH>` override. See the **Log directory resolution**
section above for the full precedence ladder.

### `ai-memory logs archive`

zstd-compresses rotated log files past the configured
`retention_days`. Idempotent.

### `ai-memory logs purge --before <date>`

Delete archived logs older than `<date>`. Surfaces a
**audit-gap warning** when the cutoff date overlaps the configured
audit retention horizon — deleting audit logs creates a compliance
hole the next `audit verify` (or external attestation) will surface.

---

## SIEM ingestion guide

The audit and operational log lines are plain UTF-8 JSON. Any SIEM
that ingests JSON ingests this. Recipes for the four most common:

### Splunk Universal Forwarder

`inputs.conf`:

```conf
[monitor:///home/op/.local/state/ai-memory/audit/audit.log]
sourcetype = ai-memory:audit
index = security_audit
disabled = 0

[monitor:///home/op/.local/state/ai-memory/logs/ai-memory.log.*]
sourcetype = ai-memory:ops
index = ai_ops
disabled = 0
```

`props.conf`:

```conf
[ai-memory:audit]
INDEXED_EXTRACTIONS = json
TIMESTAMP_FIELDS = timestamp
KV_MODE = none
```

### Datadog Agent

`/etc/datadog-agent/conf.d/ai_memory.d/conf.yaml`:

```yaml
logs:
  - type: file
    path: /home/op/.local/state/ai-memory/audit/audit.log
    service: ai-memory
    source: ai-memory-audit
    log_processing_rules:
      - type: include_at_match
        name: keep_all
        pattern: ".*"
  - type: file
    path: /home/op/.local/state/ai-memory/logs/ai-memory.log*
    service: ai-memory
    source: ai-memory-ops
```

Pair with the [JSON parser](https://docs.datadoghq.com/logs/log_configuration/parsing/)
for the audit pipeline.

### Elastic Filebeat

`filebeat.yml`:

```yaml
filebeat.inputs:
  - type: filestream
    id: ai-memory-audit
    paths:
      - /home/op/.local/state/ai-memory/audit/audit.log
    parsers:
      - ndjson:
          target: ai_memory_audit
          add_error_key: true
    fields:
      service: ai-memory
      stream: audit
  - type: filestream
    id: ai-memory-ops
    paths:
      - /home/op/.local/state/ai-memory/logs/ai-memory.log*
    fields:
      service: ai-memory
      stream: operational
```

### Loki / Promtail

`promtail.yaml`:

```yaml
scrape_configs:
  - job_name: ai-memory-audit
    static_configs:
      - targets: [localhost]
        labels:
          service: ai-memory
          stream: audit
          __path__: /home/op/.local/state/ai-memory/audit/audit.log
    pipeline_stages:
      - json:
          expressions:
            timestamp: timestamp
            action: action
            actor: actor.agent_id
            namespace: target.namespace
            outcome: outcome
      - timestamp:
          source: timestamp
          format: RFC3339
      - labels:
          action:
          outcome:

  - job_name: ai-memory-ops
    static_configs:
      - targets: [localhost]
        labels:
          service: ai-memory
          stream: operational
          __path__: /home/op/.local/state/ai-memory/logs/ai-memory.log*
```

---

## Regulatory mapping

The compliance presets propagate a well-known **retention** value into the
effective config. Set `applied = true` for the relevant preset; ai-memory
picks the longest retention when multiple presets are active.

| Preset | Citation (retention) | Retention | Notes |
|---|---|---|---|
| `soc2` | TSC CC7.2 | 2 years | Retention only — see the attestation-cadence note below. |
| `hipaa` | 45 CFR §164.316(b)(2) | 6 years | Pair with `--features sqlcipher` for required at-rest crypto. |
| `gdpr` | Art. 30 + Art. 5(1)(e) | 3 years | `pseudonymize_actors` is reserved — no implementation. |
| `fedramp` | NIST SP 800-53 AU-11 | 3 years | Retention high-water mark for federal civilian / DoD IL2-IL5. |

**Attestation cadence is not mapped, deliberately.** Earlier revisions of this
table published a per-preset attestation cadence (SOC2 60 min, FedRAMP 30 min)
against TSC CC7.2 and NIST SP 800-53 AU-12. That mapping is withdrawn: the
cadence resolver exists, but nothing consumes its value — the
`CHECKPOINT.sig` marker it would drive is RESERVED and unimplemented (see the
Quickstart note). A named control citation that resolves to a value no code
acts on is worse than no mapping, so there is no cadence column. It returns
when the emission does.

What the presets do map is **retention** (`AuditConfig::effective_retention_days`,
enforced by `ai-memory logs purge`, which warns when a purge cutoff overlaps
the configured audit-retention horizon).

The presets are configuration only. Compliance certification still
requires the broader control environment (access reviews, change
management, incident response). The audit trail is one piece of the
evidence package, not the whole thing.

---

## Operational runbook

### Rotation

The rolling appender writes one file per `rotation` cadence (default
daily). `max_files` retained on disk; older files are removed by the
appender. `ai-memory logs archive` zstd-compresses files past
`retention_days` for cold-storage handoff to the SIEM.

### Verification cadence

Run `ai-memory audit verify` from a SIEM-monitored cron / systemd
timer at least daily. A failure is a P0 — somebody touched the file.

```service
# /etc/systemd/system/ai-memory-audit-verify.service
[Unit]
Description=Verify ai-memory audit chain

[Service]
Type=oneshot
ExecStart=/usr/local/bin/ai-memory audit verify --json
SyslogIdentifier=ai-memory-audit-verify
```

```service
# /etc/systemd/system/ai-memory-audit-verify.timer
[Unit]
Description=Hourly ai-memory audit chain verification
[Timer]
OnCalendar=hourly
[Install]
WantedBy=timers.target
```

### Detecting a trail that stopped recording (#3975)

`audit verify` proves the lines on disk are intact. It cannot prove that
events which never reached the disk were written. A disk filled after
boot, an unmounted volume, or a revoked permission makes `emit` lose events
while the daemon keeps serving. Every such loss is now counted and reported:

| Signal | Meaning |
|---|---|
| `ai_memory_audit_write_failures_total` | Writes or flushes that failed. **Each may be a lost event**: a failed flush whose line did reach the file leaves no gap, and neither does a record whose newline was finished after a failed write (#4211). Run `ai-memory audit verify` for the actual gaps. |
| `ai_memory_audit_records_written_total` | Events written and flushed without error. |
| `ai_memory_audit_last_write_seconds` | UNIX time of the last successful write. Absent until the first write. |
| `ai_memory_audit_trail_active` | `1` when a trail is recording in the process, `0` when auditing is off. |
| stderr | `the audit trail failed to record an event: …`, at most once a minute, with the count of failures folded in since the previous line. |
| `ai-memory doctor` | "Audit trail (#3975)": Critical on any lost event, or when `[audit].enabled = true` but no trail is recording. |

Alert on `increase(ai_memory_audit_write_failures_total[5m]) > 0`. A lost
event also leaves a skipped value in the `sequence` column (the counter
advances before the write), and `audit verify` fails on it (#4021; see
§"`ai-memory audit verify`"). The counter covers only the process that lost
the event and only since it started; the gap stays in the file.

### Refusing writes while the trail is down (opt-in, #4400)

Counting a lost event is the default. Deployments that must not keep writing
while the trail is down can set `AI_MEMORY_REQUIRE_AUDIT_TRAIL=1`. After a
failed audit write or flush the process then refuses every later mutating
operation with `503 AUDIT_TRAIL_UNAVAILABLE` (the MCP and CLI refusals carry
the same text), through the same checkpoints the record-stop control uses
(both storage backends, coordination writes, federation receive, every MCP
write tool). Reads keep working.

The next write after a failure retries the trail, at most once a second, by
appending a real `trail_resumed` record. When that append succeeds the
refusals stop, and the record marks in the trail where recording resumed; the
events lost before it are the `sequence` gap `audit verify` reports. While
refusing, a daemon's `/metrics` shows `ai_memory_audit_trail_latched 1`; that
gauge is the only view of a running daemon's state, because `doctor` reports
its own process (`fail_closed: on, LATCHED`, Critical, only if `doctor` itself
hit the failure).

What it cannot do:

- Every audit event is written after its memory operation commits, so the
  operations already under way when the trail fails have happened: at most one
  unaudited write per write in flight at that moment (one for a single caller;
  more under concurrent load on `serve`). Each is counted in
  `ai_memory_audit_write_failures_total`, as before.
- A failed retry is a failed audit write too: it uses up a sequence number and
  is counted in `ai_memory_audit_write_failures_total`. While the trail stays
  down, that counter and the gaps `audit verify` reports therefore grow by
  about one a second from retries alone, not only from lost client events.
- A single CLI command cannot refuse its own write; it relies on the refusal to
  start when the trail cannot be opened (#3651).
- It guards this flat trail only, not the signed event chain or the forensic
  log. But it refuses through the record-stop checkpoints, so a refusing
  process also refuses the signed `governance.check` records it would add
  (each counted; the verdict is still returned).
- While refusing, it refuses every mutation this process would make, including
  credential operations such as revoking an HTTP API key. An audit outage must
  not be mistaken for "a compromised key cannot be revoked": run the revocation
  from a separate CLI process (`ai-memory agents revoke-api-key …`), which has
  its own latch and is not refused, or unset the knob and restart.
- It only acts when the flat trail is configured (`[audit].enabled = true`).
  With auditing off there is no trail to fail, so the knob changes nothing;
  `ai-memory doctor` reports that combination as a Warning (#4454).

The mode is off by default and the `asi-hard` profile does not turn it on: it
refuses live writes, so it runs for a release before it can become a hardened
default.

### Off-host attestation

Ship every line to an immutable off-host store (SIEM, S3 Object Lock,
WORM appliance) in real time. The on-host hash chain serves as a
cross-check for the off-host record.

### Incident response

A failed `audit verify` means the audit log has been tampered with.
The chain itself tells you where (precise line number + failure kind).
Cross-reference the timestamp with:

1. The off-host SIEM ingest stream (the immutable copy the on-host
   chain cross-checks against).
2. Operating-system audit (auditd / OSSEC / EndPoint EDR) for
   unauthorized writes to the log path.
3. `ai-memory doctor` for related runtime anomalies.
