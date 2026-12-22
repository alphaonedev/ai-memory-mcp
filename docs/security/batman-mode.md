---
layout: doc
---
<!-- Copyright 2026 AlphaOne LLC / SPDX-License-Identifier: Apache-2.0 -->

# Batman Mode — Security Architecture & Operational Guide (v1.0.0)

> **Open Source · Apache License 2.0 · v1.0.0 GA (schema `v109`, Rust `1.100.1` toolchain, MSRV `1.98`)**
> Licensed under the [Apache License, Version 2.0](https://github.com/alphaonedev/ai-memory-mcp/blob/main/LICENSE) ([`NOTICE`](https://github.com/alphaonedev/ai-memory-mcp/blob/main/NOTICE)). Provided **"AS IS"** without warranty (Apache-2.0 §§7–8). Security and governance controls operate only when properly deployed, configured, signed, monitored, and maintained by the operator; acceptance checks and posture reports are self-assessed engineering measurements, not third-party accreditation or legal advice.

This standalone guide documents the security architecture, threat model, Form-7 cryptographic invariants, enforcement boundaries, quarantine/record-stop containment, fail-closed denials, audit/forensic verification chain, exact step-by-step activation ceremony, and incident recovery procedures for **Batman Mode** in `ai-memory` v1.0.0 (schema `v109`). Every command, flag, error code, and boundary below is verified directly against `src/`.

---

## 1. What Batman Mode Is & Threat Model

**Batman Mode** is `ai-memory`'s full-spectrum **write-time-investment and substrate-governance architecture**: six write-time quality forms (*"pay at write time, read for free"*) paired with a **7th form — cryptographically signed substrate governance at write and external-action time** (`src/governance/agent_action.rs`, `src/governance/wire_check.rs`, `src/cli/rules.rs`).

> **Capable vs Active (Critical Distinction):**
> A default v1.0.0 installation is **Batman-capable, not Batman-active**. The schema columns and rule engine ship built in, but the operator Ed25519 key does not exist yet, seed rules `R001`–`R004` land `disabled` (`enabled = 0`) and `unsigned`, the curator daemon is not running, Form 5 confidence env vars default off, and namespace policies for Forms 2 & 6 default off. Activation is an explicit, auditable operator act.

### Threats Mitigated

| Threat Class | Without Batman Mode | With Batman Mode Active |
|---|---|---|
| **Rogue external actions** (e.g. writing to `/tmp` or tmpfs, spawning `cargo` on low disk, rogue skill exports, unauthorized federation/LLM egress) | Relies on probabilistic prompt compliance; agents repeatedly violate operator hard rules under context pressure | Evaluated deterministically against operator-signed `governance_rules` at all 4 daemon wire-points and harness `PreToolUse` hooks; `Refuse`/`Escalate` halts execution (`403 GOVERNANCE_REFUSED`) |
| **Rule tampering / silent disablement** | A compromised agent or DB edit could flip `enabled = 0`, alter a matcher, or insert an inert rule | Canonical 8-field Ed25519 operator signature verified on load (`#3430`), atomic monotonic `policy_version` digest (`#1853`), write-time matcher validation + fail-closed inert blocking rules (`#3031`), MCP rule-mutation tools disabled |
| **Memory corpus degradation & poisoning** | Duplicates, un-atomized blobs, uncalibrated confidence, missing provenance, untyped observations | Form 1 dedup-and-synthesis, Form 2 atomisation, Form 3 multi-step ingest, Form 4 citations/source spans, Form 5 confidence calibration/shadow/decay, Form 6 typed 16-variant `MemoryKind` classification |
| **Silent audit-log tampering or truncation** | Unchained logs can be silently edited or truncated | Append-only V-4 `signed_events` hash chain + Ed25519 signatures + off-table witness anchors + daily-rotated signed `forensic-<YYYY-MM-DD>.jsonl` |

---

## 2. Enforcement Boundaries (Honest Architecture)

Batman Mode operates across **three distinct enforcement boundaries**. Never overstate one boundary as another:

| Boundary | Operations Covered | Mechanism | Enforcement Guarantee |
|---|---|---|---|
| **1. Substrate-internal ops** | `memory_store`, `memory_link`, `memory_delete`, `memory_archive`, `memory_consolidate`, `memory_replay` | K9 governance pipeline + `GOVERNANCE_PRE_WRITE` `OnceLock` (`src/storage/`) | **Substrate-authoritative** — mechanically enforced inside the write path; no connected agent can bypass. |
| **2. Daemon agent-external wire-points** | Four daemon-side external sinks (table below) | `GOVERNANCE_PRE_ACTION` `OnceLock` (`src/governance/wire_check.rs`) installed once by `bootstrap_serve` | **Substrate-authoritative at the daemon boundary** — `OnceLock` cannot be reset or overridden at runtime; `Refuse` / `Escalate` aborts the syscall before execution (`403 GOVERNANCE_REFUSED`). |
| **3. Harness-owned external tools** | Harness `Bash`, `Write`, `Edit` tools outside the `ai-memory` process | Harness `PreToolUse` hook invoking `ai-memory rules check` or MCP `memory_check_agent_action` | **Substrate-rule-bound, harness-mediated** — mechanical at the operator-configured harness hook boundary, not inside the `ai-memory` binary itself. |

### The Four Wired Daemon Agent-External Sinks (`src/governance/agent_action.rs`)

| Daemon Wire-Point | `AgentAction` Variant | Source Site |
|---|---|---|
| Skill manifest & resource emission | `FilesystemWrite` | `src/mcp/tools/skill_export.rs::handle_skill_export_in_root` |
| Outbound federation peer POST | `NetworkRequest` | `src/federation/sync.rs::build_governed_peer_post` |
| Hook subprocess spawn (exec & daemon hooks) | `ProcessSpawn` | `src/hooks/executor.rs::fire_inner` and `spawn_one` |
| Outbound LLM HTTP requests | `NetworkRequest` | `src/llm.rs::check_outbound` |

### `wire_check::check` vs `wire_check::check_governed` (CLI Exemption vs Fail-Closed)

- **CLI one-shot binaries** (`ai-memory store`, `ai-memory backup`, etc.) deliberately do **not** install `GOVERNANCE_PRE_ACTION` so direct operator maintenance stays unimpeded (`wire_check::check` is a no-op when unset).
- **Daemon/MCP-only sinks** call `wire_check::check_governed`, which **fails closed** if `GOVERNANCE_PRE_ACTION` was not armed at boot (a broken bootstrap never waves an action through).
- **Stdio MCP note:** A standalone stdio `ai-memory mcp` process is SQLite-only at v1.0.0 (`#1675`) and does not run `bootstrap_serve`; for full Form-7 daemon-side enforcement plus background upkeep, run the `serve`/curator daemon and wire the harness `PreToolUse` hook.
- **HookEvent honesty (`#2758`):** `ai-memory` ships **22** `HookEvent` variants (`10` wired in production — the `9` `ELIGIBLE_REQUIRED_EVENTS` fail-closable pre-hooks plus `PreRecallExpand` — and `12` post/notify variants unwired at v1.0.0). `PreRecall`, `PreSearch`, and `PreArchive` were removed so the substrate never advertises inert pre-read gates.

### Quarantine, Contamination & Record-Stop Containment

Batman Mode pairs Form-7 rules with three system-enforced containment invariants across the **8-state `LifecycleState` machine** (`Open`, `Active`, `Blocked`, `Done`, `Abandoned`, `Tombstoned`, `Quarantined`, `Contaminated`, `src/models/memory.rs`):

- **System-only `Quarantined` (`#1948` / `#2402`):** Unattributed inbound writes under `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED=1` (pinned ON under `asi-hard` and `FLOOR` on `federated`/`hive` shapes, `#2967`) land in `Quarantined` symmetrically across both `/api/v1/sync/push` and pull catch-up (`/api/v1/sync/since`), as do rows from reputation-degraded peers (`AI_MEMORY_FED_PEER_QUARANTINE_THRESHOLD = 10`, window `3600s` -> `peer_reputation_degraded`) and unattested rows imported with `ai-memory import --quarantine-unverified`. Quarantined rows are hidden from recall/search/list, keep their `(title, namespace)` uniqueness slot, cannot be self-entered or self-exited by callers (`Quarantined` is absent from `can_transition_to`, and inbound replication validates `can_federation_transition_to`), and return to `Open` only via operator `ai-memory quarantine release <id>` (with constant-time content-hash binding; disable auto-dequarantine via `AI_MEMORY_FED_DISABLE_AUTO_DEQUARANTINE=1`).
- **Cascade `Contaminated` & atomic subtree decontamination (`#3324`):** Link-creation auto-contamination (`AI_MEMORY_AUTO_CONTAMINATE_LINKS`, default `reflections`, or `supersedes`/`all`/`off`) fires symmetrically across MCP, HTTP, and CLI; `kg_invalidate --cascade` contaminates provenance descendants; inbound ancestor taint checks (`src/federation/inbound_taint.rs`) prevent re-infection across both push/pull arrival orders; `memory_swarm_rewind` / `ai-memory swarm-rewind --store-url --auto-freeze-routines` unwinds up to `256` hops (`10,000`-node ceiling, explicit `truncated` flag, opt-in `include_recall_consumers`) on both SQLite and PostgreSQL; and `ai-memory quarantine release <id> --subtree --operator-key <path>` / `POST /api/v1/admin/quarantine/{id}/release-subtree` atomically decontaminates verified subtrees with `OperatorDecontaminateKey`.
- **Signed record-stop, read-freeze & `[swarm_guard]` circuit breakers (`governance-stopper`, `ai-memory stop`, `crates/ai-memory-sal/src/record_stop.rs`, `src/swarm_guard/mod.rs`):** Local `ai-memory stop` freezes all **52** mutating MCP tools (including `memory_skill_export`, `#3818`) while keeping all **54** read-only tools live (`src/mcp/read_only_tools.rs`). Passing `--freeze-reads` (or `POST /api/v1/admin/record-stop` with `freeze_reads: true`) also fails caller HTTP read routes closed with HTTP `503 RECORD_STOPPED` while keeping admin inspection/lift routes live; `--fleet` broadcasts an Ed25519-signed `SignedFleetRecordStop`. Paired with `[swarm_guard]` (four LLM-free sliding-window sensors tripping HTTP `429 SWARM_GUARD_TRIPPED` + optional `auto_record_stop`) and `[corroboration]` (`cap_non_operator_writes`, `memory_corroborate`), multi-agent poisoning cascades are bounded before runaway spend or echo convergence occurs.

---

## 3. The 7 Forms & Acceptance Invariants

| Form | Capability | Schema / Surface | Activation Gate | v1.0.0 Backend / Transport Truth |
|---|---|---|---|---|
| **1 — Online dedup & synthesis** | Pre-write batch dedup/update/delete/no-op LLM pass + curator sweeps | `governance_rules`, `signed_events` | Always on under `--tier autonomous` | Active on MCP write path + curator daemon |
| **2 — Atomise-before-embed** | Decomposes large writes into atoms before embedding | `memories.atom_of`, `memories.atomised_into` | Namespace standard `GovernancePolicy`: `auto_atomise = true`, `auto_atomise_mode = "synchronous"` + **wired curator** | **MCP stdio + SQLite + wired `LlmCurator`** = synchronous atoms-before-response (`atomise_outcome: "atomised"`). **HTTP + SQLite** = always deferred (`deferred_on_http`, `queued`). **PostgreSQL** = unsupported (`skipped_backend_unsupported`; no heuristic fallback because atomisation archives the parent). Loopback Ollama satisfies `AI_MEMORY_INFERENCE_EGRESS=loopback-only`. |
| **3 — Multi-step ingest** | Prompt-cache-reusing deterministic-then-LLM ingest orchestrator | MCP tool `memory_ingest_multistep` (`Family::Power`+) | `--profile full` (106 advertised tools) or `power` | Available out of the box on autonomous tier |
| **4 — Fact provenance** | Atom-grain citation and source-URI tracking | `memories.citations`, `source_uri`, `source_span` | Always on (schema `v38`+, current `v109`) | Persisted on every write |
| **5 — Confidence, shadow & decay** | Auto-confidence calibration, shadow scoring, freshness decay | `confidence_source`, `confidence_decayed_at`, `confidence_shadow_observations` | Process env vars on MCP + curator: `AI_MEMORY_AUTO_CONFIDENCE=1`, `AI_MEMORY_CONFIDENCE_SHADOW=1`, `AI_MEMORY_CONFIDENCE_DECAY=1` (optional `AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE`) | Requires curator daemon for background decay sweeps |
| **6 — MemoryKind vocabulary** | 16-variant typed memory classification (`Observation`, `Reflection`, `Persona`, `Concept`, `Entity`, `Claim`, `Relation`, `Event`, `Conversation`, `Decision`, `Goal`, `Plan`, `Step`, `Told`, `Instruction`, `Intervention`) | `memories.memory_kind`, `entity_id`, `mentioned_entity_id` | Namespace standard `GovernancePolicy`: `auto_classify_kind = "regex_then_llm"` (or `"regex_only"`) | Curator backfills rows written prior to policy activation |
| **7 — Substrate-authority governance** | Operator-signed declarative action rules (`R001`–`R004` + custom) | `governance_rules` (SQLite), `signed_events`, `policy_version` | Operator key (`rules keygen`) + signed enabled rules (`rules sign-seed`, `rules enable --id <ID> --sign` / `governance install-defaults --yes`) | Governance rules live in the SQLite governance DB (`src/governance/policy_version.rs`); while PostgreSQL supports **97 of 111 HTTP route registrations (84 of 97 unique paths)**, HTTP `/api/v1/memory/rules` and `/api/v1/memory/check-agent-action` return fail-closed HTTP `501` on PostgreSQL (`src/handlers/postgres_gate/route_allowlist.rs`). |

### Acceptance Suite Invariants (`scripts/batman-mode-acceptance.sh`)

The bundled acceptance harness codifies **22 structural checks** (plus 5 optional `--behavioral` write-probe checks `B1`–`B5`):
- **Prerequisites (`P1`–`P3`):** `ai-memory` binary on `PATH`, `schema_version >= 38` (v1.0.0 is `v109`), local LLM/Ollama reachable.
- **Form 1 (`F1.1`–`F1.2`):** `governance_rules` and `signed_events` tables exist.
- **Form 2 (`F2.1`–`F2.2`):** `atomised_into` and `atom_of` columns exist.
- **Form 3 (`F3.1`):** `memory_ingest_multistep` advertised in MCP `tools/list` at `--profile full --tier autonomous`.
- **Form 4 (`F4.1`–`F4.3`):** `citations`, `source_uri`, and `source_span` columns exist.
- **Form 5 (`F5.1`–`F5.6`):** `confidence_source`, `confidence_shadow_observations`, `confidence_decayed_at` exist; all 3 Form-5 env vars wired into MCP or curator service; target namespace has `standard_id` with `auto_atomise = true` and `auto_classify_kind` enabled.
- **Form 6 (`F6.1`–`F6.2`):** `memory_kind`, `entity_id`, and `mentioned_entity_id` columns exist.
- **Form 7 (`F7.1`–`F7.4`):** `operator.key` exists with mode `0600`; `R001`–`R004` all `enabled = true` and `attest_level = "operator_signed"`; negative smoke test (`/tmp/...`) returns `decision = "refuse", rule_id = "R001"`; positive smoke test returns `decision = "allow"`.
- **Upkeep (`U1`–`U2`):** `ai-memory ... curator --daemon` running and persistent OS service unit (`systemd` user unit or `launchd` LaunchAgent) installed.

---

## 4. Form-7 Cryptographic Signing & Fail-Closed Denials

### Operator Key Custody & Resolution Order (`src/cli/rules.rs`)

`ai-memory rules keygen` generates a 32-byte Ed25519 private seed (`operator.key`, mode `0600`) and its base64 public verifier (`operator.key.pub`, mode `0644`). The private seed is **never** printed to stdout, stderr, or any memory — only the `sha256(public_key)[:16]` fingerprint is logged.

Mutation verbs (`add`, `enable`, `disable`, `remove`, `sign-seed`, and signed `governance install-defaults`) resolve the operator signing key across three layouts in order (`load_operator_signing_key_from_dir`):
1. `<key_dir>/operator.priv` + `operator.pub` (legacy pair)
2. `<key_dir>/operator.key` + `operator.key.pub` (staged under keys dir)
3. `<config-dir>/ai-memory/operator.key` + `operator.key.pub` (parent singleton written by `rules keygen`)

Use `--key-dir <path>` (or the key-directory environment override documented in [`docs/CLI_REFERENCE.md`](../CLI_REFERENCE.md)) to relocate the key directory off `$HOME`.

### What the Signature Commits To

`rules_store::canonical_bytes_for_signing` signs **8 fields**:
`id`, `kind`, `matcher`, `severity`, `reason`, `namespace`, `created_by`, and **`enabled`**.

Because `enabled` is inside the signed payload, a raw SQL `UPDATE governance_rules SET enabled = 1` (or `0`) immediately invalidates the signature. Once an operator public key is present, the L1-6 load gate **verifies every enabled rule's signature on load** and drops any row whose signature is missing or invalid (`#3430`). Raw `enabled = 1` is **not** enforcement state; every status surface (`rules list`, MCP `memory_rule_list`, `governance install-defaults`, `doctor`) projects one of four exact `RuleEnforcement` states (`src/governance/rules_store.rs`):

| `RuleEnforcement` State | Meaning | Enforces? |
|---|---|---|
| `disabled` | `enabled = 0` | No (intentionally off) |
| `enforced` | `enabled = 1` and passes the L1-6 verification gate | **Yes** |
| `skipped_unsigned` | `enabled = 1`, operator pubkey is resolved, row is `unsigned` | **No** (silently dropped until signed) |
| `skipped_signature_invalid` | `enabled = 1`, `operator_signed`, signature fails verification | **No** (tampered or wrong operator key) |

### Action Kinds, Matcher Grammar & Decision Verdicts

| `kind` | Required Matcher Key (JSON type) | Optional Keys | Notes |
|---|---|---|---|
| `bash` | `command_substring` (`string`) | — | **Literal substring only** (never regex); regex metacharacters rejected at `rules add` (`#767`). Legacy `command_regex` is deprecated. |
| `filesystem_write` | `glob` (`string`) | — | Substrate glob (`*` single segment, `**` cross-`/`). |
| `network_request` | `host` (`string`) | — | Canonicalised host + optional `:port` (`#4300`/`#4414`/`#4415`). |
| `process_spawn` | `binary` (`string`) | `args_contain` (`string`), `disk_free_min_gib` (`uint`) | Program name match + optional argv substring / free-disk threshold. |
| `custom` | `kind` (`string`) | `namespace_glob`, `tier`, `title_contains` | Extension point (e.g. `memory_write`). |
| `read_action` | `surface`, `namespace`, `query_substring` (`string`), or `all` (`bool`) | — | PE-2 read-path gating (`#1730`). |

**Four `Decision` Verdicts (`src/governance/agent_action.rs`):**
- `Allow` — action proceeds.
- `Warn` — action proceeds; warning recorded to `signed_events`.
- `Refuse` — action blocked immediately (`GovernanceRefusal`, HTTP `403 GOVERNANCE_REFUSED`).
- `Escalate` — **fails closed identically to `Refuse`** (`Decision::is_block`, schema `v66` / `#697`) pending human review.

### Summary of Fail-Closed Denials

1. **Missing `--sign` or missing/loose-mode operator key:** Every rule mutation refuses with `governance.no_operator_key`; no DB write occurs.
2. **MCP rule mutation blocked:** Rule mutation tools (`rule_add`, `rule_enable`, `rule_disable`, `rule_remove`) are explicitly disabled over MCP stdio (`governance.not_available_over_mcp`) so an agent cannot edit its own rules; MCP exposes only the read-only `memory_rule_list` and `memory_check_agent_action` tools.
3. **Write-time matcher validation & inert blocking rules (`#3031`):** `rules add` and `rules enable` reject malformed JSON, unknown matcher keys, or wrong value types. If a pre-existing enabled blocking rule (`refuse`/`escalate`) has an inert matcher, the engine **fails closed** (blocks with `tracing::error!`) rather than silently allowing; `rules list` flags `inert: true`.
4. **`network_request` host canonicalisation (`#4300`, `#4414`, `#4415`):** Both rule and request hosts normalize case, trailing root dot, Unicode punycode A-labels, IPv4 dotted quads, and IPv4-mapped IPv6 literals. An uncanonicalisable request host or malformed port pattern over-blocks against every active `refuse`/`escalate` network rule.
5. **Boot-time operator pubkey gate (`[governance].require_operator_pubkey = true`):** Refuses daemon startup if any `enabled = 1` rule exists and no operator public key is resolved. Automatically forced ON under `AI_MEMORY_SECURITY_PROFILE=asi-hard`.
6. **Hardened posture pins (`src/security_profile.rs`):** Under `asi-hard` (`production`/`federated`/`hive` shapes):
   - `AI_MEMORY_PERMISSIONS_MODE=enforce` (refuses `off`/`advisory`)
   - `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` pinned unset (rule consultation errors stay fail-closed)
   - `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=1` (refuses inbound federated push carrying a detected-stale `policy_version`)
   - `AI_MEMORY_REQUIRE_FORENSIC_SINK=1` (refuses boot if forensic log tail cannot be established)

---

## 5. Audit, Policy-Version & Forensic Chain

Every rule mutation and every `check_agent_action` evaluation writes verifiable cryptographic telemetry:

1. **Monotonic `policy_version` (`src/governance/policy_version.rs`, `#1853`):**
   - `seq` = append-only count of `governance.policy_version_advanced` events in `signed_events`.
   - `digest` = SHA-256 over the `id`-sorted canonical signing bytes of all `enabled` rules.
   - Updated atomically inside the same `BEGIN IMMEDIATE` transaction as every signed rule mutation (`rules add --sign`, `enable`, `disable`, `remove`, signed `governance install-defaults`).
2. **`signed_events` V-4 Hash Chain:** Every `governance.check`, `governance.policy_version_advanced`, and substrate write event is hash-chained and Ed25519-signed.
3. **Daily-Rotated Signed Forensic Log:** `forensic-<YYYY-MM-DD>.jsonl` carries Ed25519-signed forensic records (including mTLS binding denials and governance refusals).
4. **Independent Verification (`src/cli/verify_audit_trail.rs`):**

Verify the entire hash chain, sequence contiguity, off-table witness truncation, and head-hash:

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db verify-audit-trail --json
```

Run a windowed audit review (still verifies hash linkage across the `--since` boundary):

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db verify-audit-trail \
  --since 2026-12-01T00:00:00Z
```

Enforce strict per-row Ed25519 signature verification against an out-of-band daemon public-key pin:

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db verify-audit-trail \
  --audit-pubkey "<url-safe-no-pad-base64-pubkey>"
```

Exit code `0` = chain intact with zero gaps; exit code `1` = chain break, sequence gap, off-table tail truncation (`#1850`), same-length suffix rewrite (`#1873`), or unverified signature under `--audit-pubkey`.

---

## 6. Exact Step-by-Step Activation Runbook

### Prerequisites

- `ai-memory` v1.0.0 (`ai-memory --version`), schema `v109`.
- Local Ollama (or configured `[llm]` backend; loopback Ollama satisfies `AI_MEMORY_INFERENCE_EGRESS=loopback-only`) with `gemma4:e4b` and `nomic-embed-text-v1.5` pulled.
- `~/.config/ai-memory/config.toml` configured in canonical v2 sectioned shape (`schema_version = 2`) with `--tier autonomous` and `[governance].require_operator_pubkey = true` (validate any time with `ai-memory config check` and `ai-memory config show --effective`):

```toml
schema_version = 2
tier = "autonomous"
db = "/var/lib/ai-memory/ai-memory.db"

[llm]
backend = "ollama"
base_url = "http://127.0.0.1:11434"
model = "gemma4:e4b"

[embeddings]
backend = "ollama"
base_url = "http://127.0.0.1:11434"
model = "nomic-embed-text-v1.5"

[reranker]
enabled = true

[storage]
default_namespace = "main"

[mcp]
profile = "full"

[governance]
require_operator_pubkey = true
```

Export the DB path once for the interactive activation steps:

```bash
export AI_MEMORY_DB=/var/lib/ai-memory/ai-memory.db
```

### Step 1 — Generate the Operator Ed25519 Keypair

```bash
ai-memory rules keygen
```

Verify permissions (`0600` private seed, `0644` public verifier) and back up `operator.key` to your offline operator vault. (Refuses to overwrite an existing key unless `--force` is passed.)

### Step 2 — Sign the Four Seed Rules (`R001`–`R004`)

```bash
ai-memory rules sign-seed
```

This signs `R001`–`R004` (`attest_level = "operator_signed"`) while keeping `enabled = 0`:

| Rule | Kind | Matcher | Refusal |
|---|---|---|---|
| `R001` | `filesystem_write` | `{"glob":"/tmp/**"}` | Refuses writes under `/tmp/**` |
| `R002` | `filesystem_write` | `{"glob":"/var/tmp/**"}` | Refuses writes under `/var/tmp/**` |
| `R003` | `filesystem_write` | `{"glob":"/private/tmp/**"}` | Refuses writes under `/private/tmp/**` (macOS realpath of `/tmp`) |
| `R004` | `process_spawn` | `{"binary":"cargo","disk_free_min_gib":20}` | Refuses `cargo` spawns when free disk is below 20 GiB |

### Step 3 — Enable the Signed Rules

Either activate each rule explicitly with `--id` and `--sign`:

```bash
for r in R001 R002 R003 R004; do
  ai-memory rules enable --id "$r" --sign
done
```

Or use the atomic signed batch verb (`#3430`, re-signs over post-state `enabled = 1` and advances `policy_version` in one transaction):

```bash
ai-memory governance install-defaults --yes
```

### Step 4 — (Optional) Add Deployment-Specific Rules

```bash
ai-memory rules add \
  --id R100-no-exfil \
  --kind network_request \
  --matcher '{"host":"*.untrusted.example.invalid"}' \
  --severity refuse \
  --reason "block outbound requests to untrusted domains" \
  --sign
```

### Step 5 — Bind Namespace Standard Policy (Forms 2 & 6)

Create the policy memory and attach it to `main` (repeat per namespace). Via CLI:

```bash
POLICY_JSON=$(ai-memory --db "$AI_MEMORY_DB" namespace batman-policy --json | tail -n +2)
STD_ID=$(ai-memory --db "$AI_MEMORY_DB" store \
  --namespace main --tier long \
  --title "batman-active standard for main" \
  --content "Namespace standard: Form 2 sync atomise + Form 6 regex_then_llm classify." \
  --json | tail -1 | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('id') or d.get('memory_id',''))")
ai-memory --db "$AI_MEMORY_DB" namespace set-standard \
  --namespace main --id "$STD_ID" --governance "$POLICY_JSON"
```

*(Alternatively via MCP: call `memory_store` with `metadata.governance` carrying `auto_atomise`, `auto_atomise_mode`, `auto_atomise_threshold_cl100k`, `auto_atomise_max_atom_tokens`, `auto_classify_kind`, `max_reflection_depth`, plus required `write`/`promote`/`delete`/`approver`/`inherit` fields, then call `memory_namespace_set_standard`.)*

### Step 6 — Wire Form 5 Env Vars & Persistent Curator Daemon

Add the three Form-5 environment variables to both your MCP client launch configuration and your curator OS service unit:

```ini
# Example ~/.config/systemd/user/ai-memory-curator.service
[Unit]
Description=ai-memory autonomous curator (Batman Mode)
After=network.target

[Service]
Type=simple
ExecStart=%h/.local/bin/ai-memory --db /var/lib/ai-memory/ai-memory.db curator --daemon --interval-secs 300 --max-ops 100
Environment=AI_MEMORY_AUTO_CONFIDENCE=1
Environment=AI_MEMORY_CONFIDENCE_SHADOW=1
Environment=AI_MEMORY_CONFIDENCE_DECAY=1
StandardOutput=append:%h/.local/state/ai-memory/log/curator.log
StandardError=append:%h/.local/state/ai-memory/log/curator.log
Restart=on-failure
RestartSec=30s
Nice=5

[Install]
WantedBy=default.target
```

Enable and start the service:

```bash
mkdir -p ~/.local/state/ai-memory/log
systemctl --user daemon-reload
systemctl --user enable --now ai-memory-curator.service
systemctl --user status ai-memory-curator.service
```

*(For macOS LaunchAgent plists and optional `--reflect` reflection-pass curator setup, see [`docs/batman-active-mode.md`](../batman-active-mode.md). If using a cloud LLM backend with a service manager, configure `[llm].api_key_file` mode `0400` because service managers do not inherit login-shell exports.)*

### Step 7 — Harden Runtime Posture & Wire Harness `PreToolUse` Hook

- For production nodes, set `[deployment] shape = "production"` (or `"federated"`) in `config.toml` or export `AI_MEMORY_SECURITY_PROFILE=asi-hard` on the daemon service so all 32 hardened security knobs — including `[governance].require_operator_pubkey = true`, `AI_MEMORY_PERMISSIONS_MODE=enforce`, `AI_MEMORY_REQUIRE_WITNESS=1`, `AI_MEMORY_REQUIRE_ROLE_SEPARATION=1` (`governance-recorder`, `governance-judge`, `governance-stopper`), `AI_MEMORY_REQUIRE_FORENSIC_SINK=1`, and `AI_MEMORY_MTLS_AGENT_BINDING=enforce` — are pinned ON and cannot be loosened. Enroll `AI_MEMORY_OPERATOR_PUBKEY` / `AI_MEMORY_APPROVER_PUBKEYS` so `Decision::Escalate` routes to a satisfiable signed-approval quorum (`R40`).
- To extend Form-7 rules to harness-owned tools (`Bash`, `Write`, `Edit`), install the Claude Code `PreToolUse` policy gate directly with `ai-memory install claude-code --hook pretool --apply` (preview first without `--apply`), or configure another harness's `PreToolUse` hook to invoke `ai-memory rules check --kind <kind> --payload <json>` and block on `"decision": "refuse"` or `"decision": "escalate"`.

---

## 7. Verification Checklist

Run every check below after activation and after any rule or config change:

1. Confirm all active rules are `operator_signed`, `enabled`, and **not** `inert`:

```bash
ai-memory rules list --json
```

2. Negative Form-7 smoke test (must return `decision=refuse`, `rule_id=R001`):

```bash
ai-memory rules check \
  --kind filesystem_write \
  --payload '{"path":"/tmp/batman-smoke.txt"}' \
  --agent-id verify
```

3. Positive Form-7 smoke test (must return `decision=allow`):

```bash
ai-memory rules check \
  --kind filesystem_write \
  --payload '{"path":"/var/lib/ai-memory/scratch/batman-smoke.txt"}' \
  --agent-id verify
```

4. Run the full 22-check Batman Mode acceptance suite (exit `0` = Batman-ACTIVE):

```bash
scripts/batman-mode-acceptance.sh --db "$AI_MEMORY_DB" --namespace main
```

5. Optional end-to-end live write probe (tests Forms 1/2/4/6 + `signed_events` growth):

```bash
scripts/batman-mode-acceptance.sh --db "$AI_MEMORY_DB" --namespace main --behavioral
```

6. Verify Atomisation Curator, `policy_version` digest, and transit/key posture:

```bash
ai-memory doctor
```

7. Verify append-only `signed_events` audit chain integrity (exit `0` = clean):

```bash
ai-memory verify-audit-trail --json
```

---

## 8. Incident Response & Recovery Procedures

### Scenario A — Rule Present in DB but Marked `inert: true` or Not Enforcing

**Cause:** A rule was edited directly via SQL (invalidating its Ed25519 signature over the 8 canonical fields) or predates `#3031` matcher validation.

**Recovery:**
1. Run `ai-memory rules list --json` to identify any rule with `inert: true` or unverified enforcement state.
2. If the matcher is valid and only the signature broke, re-sign via `ai-memory rules enable --id <ID> --sign`.
3. If the matcher is malformed/inert, remove and re-add cleanly:
   ```bash
   ai-memory rules remove --id <ID> --sign
   ai-memory rules add --id <ID> --kind <kind> --matcher '<valid-json>' --severity refuse --reason '<reason>' --sign
   ```
4. Re-verify with `ai-memory rules check` and `ai-memory doctor`.

### Scenario B — Lost or Compromised `operator.key`

**Impact:** Existing signed rules still verify against `operator.key.pub` until rotated, but no new rules can be signed (lost key), or an attacker with `operator.key` could forge rule mutations (compromised key).

**Recovery:**
1. Audit the incident window immediately:
   ```bash
   ai-memory verify-audit-trail --since <incident-start-RFC3339> --json
   ai-memory rules list --json
   ```
2. Mint a fresh operator keypair (emits a loud stderr warning by design):
   ```bash
   ai-memory rules keygen --force
   ```
3. Re-sign all seed and custom rules under the new operator key so every active rule verifies cleanly:
   ```bash
   ai-memory rules sign-seed
   ai-memory governance install-defaults --yes
   ```
   And for every custom rule ID:
   ```bash
   ai-memory rules enable --id "<CUSTOM_ID>" --sign
   ```
4. If `AI_MEMORY_OPERATOR_PUBKEY` is pinned out-of-band in service environments or peer checks, distribute the new `operator.key.pub` value and restart the daemon.
5. Verify `ai-memory doctor` reports the new `policy_version` digest and `scripts/batman-mode-acceptance.sh` exits `0`.

### Scenario C — Audit Chain Break, Tail Truncation, or Head-Hash Mismatch

**Trigger:** `ai-memory verify-audit-trail` exits `1` reporting `first_break_sequence`, `truncation` (`#1850`), or `head_hash` mismatch (`#1873`).

**Recovery:**
1. **Freeze the node:** Stop the daemon and curator immediately (`systemctl --user stop ai-memory-curator.service` / `systemctl stop ai-memory`) to preserve forensic evidence.
2. **Preserve forensic copy:** Copy the database file and `forensic-*.jsonl` logs to an isolated incident-response directory.
3. **Inspect scope:** Run `ai-memory verify-audit-trail --json` against the preserved copy to record `first_break_sequence`, `anchored_head`, and `db_head`.
4. **Restore clean state:** Restore from the last operator-signed verified backup (`ai-memory restore --from /var/backups/ai-memory --latest --yes`), re-verify `ai-memory verify-audit-trail` exits `0`, and rotate both `operator.key` and `daemon.priv` (`ai-memory identity succeed --agent-id daemon`) if host compromise is suspected.

### Scenario D — Controlled Rollback to Batman-Capable-But-Inactive

1. Stop persistent curator daemon(s):

```bash
systemctl --user disable --now ai-memory-curator.service
```

2. Disable active rules through the signed path (preserves signatures and audit trail):

```bash
for r in R001 R002 R003 R004; do
  ai-memory rules disable --id "$r" --sign
done
```

3. Optionally detach namespace standards via MCP `memory_namespace_clear_standard` and unset `AI_MEMORY_AUTO_CONFIDENCE`, `AI_MEMORY_CONFIDENCE_SHADOW`, and `AI_MEMORY_CONFIDENCE_DECAY` from your MCP client and curator service units.

Disabled rules remain in `governance_rules` with valid signatures and can be re-enabled anytime via `ai-memory rules enable --id <ID> --sign`.

---

## Related Documentation

- [What's New in v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html)
- [Complete v1.0.0 GA Surface Reference](https://github.com/alphaonedev/ai-memory-mcp/blob/main/docs/REFERENCE-V1.0.0-SURFACE.md)
- [Zero-Touch Cryptographic Key Lifecycle Management](./crypto-key-lifecycle.md)
- [Activating Batman Mode (Single-Node Operator How-To)](../batman-active-mode.md)
- [Substrate-Level Agent-Action Rules Engine](../governance/agent-action-rules.md)
- [Signed Rule Packs (Refuse-by-Default Template)](../governance/signed-rule-pack.md)
- [Policy Engine Deep Dive](../policy-engine.md)
- [Enterprise Audit Trail](./audit-trail.md)
- [Crypto-Erase & Erasure Attestation](./crypto-erase.md)
