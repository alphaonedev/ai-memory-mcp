---
layout: doc
---
# Activating Batman Mode — full-spectrum write-time-investment substrate

> v0.7.0 ships **6 of 6 of Batman's write-time-investment forms + the 7th**
> (substrate-authority at write) — all `IMPLEMENTED` per the post-closeout
> state in [`docs/internal/batman-framework-audit.md`](internal/batman-framework-audit.html).
> A default install is **Batman-capable, not Batman-active**: opt-ins are
> off, the operator key doesn't exist, R001–R004 seed rules are unsigned
> and disabled, the curator daemon isn't running, and per-namespace
> policies for Form 5 shadow_mode + Form 6 auto_classify default off.
>
> This document is the operator-facing how-to for going from
> Batman-capable → Batman-active on a single node (T1/T2 in the
> [architectures matrix](https://alphaonedev.github.io/ai-memory-mcp/architectures.html)).
> Tracking: [issue #800](https://github.com/alphaonedev/ai-memory-mcp/issues/800).

## What is Batman Mode?

"Batman" refers to the 6-form write-time-investment framework published
in *"Pay at write time, read for free"*. The thesis: memory quality is
set at WRITE time, not retrieval time. No amount of rerank fixes a
substrate that ingested duplicates, un-atomized blobs, untyped facts,
no provenance, no confidence, and no governance.

ai-memory v0.7.0 implements all 6 + adds a 7th (substrate-authority over
agent-EXTERNAL actions at write time). The forms:

| Form | What it does | Activation gate |
|---|---|---|
| 1 — Online dedup-and-synthesis | One batch action-emitting LLM call BEFORE write (add/update/delete/no-op verbs). | **Always on** in MCP write path (autonomous tier) |
| 2 — Synchronous atomise-before-embed | On **MCP stdio + sqlite**, a successful synchronous atomisation decomposes the source before embedding its atoms. HTTP + sqlite runs deferred; postgres does not run the atomiser. | **Schema always on; behavior gated on `GovernancePolicy.auto_atomise = true` + `auto_atomise_mode = "synchronous"` in a namespace standard memory, AND on a wired curator — see the note below** |
| 3 — Multi-step ingest orchestrator | Prompt-cache reuse + explicit-trust deterministic-then-LLM helpers. | **Always available** as `memory_ingest_multistep` MCP tool (`Family::Power`+) |
| 4 — Fact-provenance | `citations` + `source_uri` + `source_span` (atom-grain span) columns. | **Always on** in store schema (sqlite v38+) |
| 5 — Confidence + shadow-mode + freshness decay | Auto-confidence calibration; shadow-mode side-by-side scoring; exponential freshness decay on recall. | **Three process-level env vars** on the MCP server + curator daemon: `AI_MEMORY_AUTO_CONFIDENCE=1`, `AI_MEMORY_CONFIDENCE_SHADOW=1`, `AI_MEMORY_CONFIDENCE_DECAY=1` |
| 6 — MemoryKind vocabulary | 16-variant enum: `Observation` / `Reflection` / `Persona` / `Concept` / `Entity` / `Claim` / `Relation` / `Event` / `Conversation` / `Decision` / `Goal` / `Plan` / `Step` / `Told` / `Instruction` / `Intervention` (see [`memory-kind-vocab.md`](memory-kind-vocab.md)). | Vocabulary always in schema (`memories.memory_kind`); **auto-classify gated on `GovernancePolicy.auto_classify_kind = "regex_then_llm"` (or `regex_only`) in a namespace standard memory** |
| 7 — Substrate-authority at write | `check_agent_action` consulted at substrate-internal write paths AND at the four agent-EXTERNAL daemon wire-points (skill emission, federation POST, hook subprocess spawn, LLM HTTP) via `wire_check::check` — shipped v0.7.0 (#760). | **Operator key + R001–R004 signed + enabled**; the agent-EXTERNAL hook is armed only under the `serve`/curator daemon |

### What Form 2 actually requires (v1.0.0, #2983-#2987)

The v1.0.0 guarantee is specific to the transport and backend:

| Write surface / backend | Execution | Response evidence |
|---|---|---|
| MCP stdio / sqlite, configured `synchronous` | Curator runs inline; successful atoms and parent archive are visible before the response. | `atomise_mode: "synchronous"`, `atomise_outcome: "atomised"` |
| HTTP / sqlite, configured `synchronous` | Work is deferred to the bounded worker; the response does not promise atoms already exist. | On enqueue: `atomise_mode: "deferred"`, `atomise_mode_configured: "synchronous"`, `atomise_mode_reason: "deferred_on_http"`, `atomise_outcome: "queued"` |
| Postgres-backed daemon | The parent write is stored; the atomiser does not run. | With a wired curator: `atomise_mode: "off"`, `atomise_mode_reason: "backend_unsupported"`, `atomise_outcome: "skipped_backend_unsupported"` |

A configured mode alone does not prove a split happened. Check the outcome:
`skipped_*` and `failed` do not carry the successful Form 2 guarantee. A
postgres daemon without a curator omits the atomisation disposition rather
than reporting an attempted split. PostgreSQL support is tracked in
[issue #8255](https://github.com/alphaonedev/ai-memory-mcp/issues/8255);
the backend port requires the operator's milestone decision.

Three things are load-bearing, and two of them were undocumented until
v1.0.0:

1. **A wired curator.** `LlmCurator` is the ONLY production `Curator`
   implementation, so `auto_atomise: true` on a daemon with no `[llm]`
   backend — or with `AI_MEMORY_INFERENCE_EGRESS` refusing the resolved
   target — is a **dead knob**: the write lands whole and reports
   `atomise_outcome: "skipped_no_curator"`. **auto_atomise REQUIRES a
   wired curator.** A **loopback Ollama satisfies the certified
   loopback-only egress posture** (`AI_MEMORY_INFERENCE_EGRESS=loopback-only`),
   so the certified deployment shape can run Form 2 without any external
   vendor egress. `ai-memory doctor` carries an **Atomisation Curator**
   section that names this condition, and the daemon WARNs at boot.
   There is deliberately **no deterministic splitter fallback**:
   atomisation ARCHIVES the parent, so a heuristic substitute would be
   an unintentional-data-loss path.

2. **The right surface.** At v1.0.0, Form 2's *atoms-before-the-response*
   guarantee is an **MCP-stdio + sqlite** property. The HTTP
   `POST /api/v1/memories` funnel always runs **DEFERRED** — even for a
   `synchronous`-configured namespace — because a synchronous curator
   round trip there would hold the daemon's single sqlite handle and an
   admission-control permit for the whole LLM call. The response says so
   honestly: `atomise_mode: "deferred"`,
   `atomise_mode_configured: "synchronous"`,
   `atomise_mode_reason: "deferred_on_http"`.

3. **A sqlite backend.** The atomiser is `rusqlite::Connection`-bound.
   A postgres-backed daemon reports
   `atomise_outcome: "skipped_backend_unsupported"` and NEVER falls
   through to a sqlite handle — atoms landing in a different store than
   their source would be mixed-state corruption.

`ai-memory doctor`'s **Atomisation Curator** note states the same
MCP-stdio + sqlite boundary. On a postgres daemon, `capabilities.atomisation`
marks `tool`, `cli`, `auto`, and `curator` as `"unsupported_on_postgres"`,
sets `unsupported_on_postgres: true`, and supplies `unsupported_reason`.
These are backend capability disclosures, not confirmation that a particular
write produced atoms; use the store response for that check.

The `deferred` mode routes through a **bounded, single-consumer
background worker**. A full queue drops the job with a counted WARN and
an honest `atomise_outcome: "skipped_queue_full"` — a DEGRADE (no atoms
for that write; `memory_atomise` recovers it), never a write failure.

Forms 1, 3, 4 are on by default in the MCP write path the moment you
launch with `--tier autonomous`. Forms 2, 5, 6, 7 need explicit
activation — Form 2 + 6 via a namespace standard memory, Form 5 via
process env vars on the MCP + curator, Form 7 via the operator key and
the four seed rules. This guide covers all four activations and how to
make them permanent.

## Prerequisites

- ai-memory `v0.7.0` or later (`ai-memory --version`)
- Ollama running locally with `gemma4:e4b` and `nomic-embed-text-v1.5`
  pulled (or your equivalent autonomous-tier stack)
- The MCP server launched with `--tier autonomous` and a non-`core`
  profile (`--profile full` exposes all 106 advertised entries — 105 callable tools plus `memory_capabilities`; `power` is
  the recommended ceiling for normal operators)
- `~/.config/ai-memory/config.toml` exists (default location on every
  platform; on macOS the identity **keys** live under
  `~/Library/Application Support/ai-memory/` but the **config file** resolves at
  `~/.config/ai-memory/config.toml` — the keys/config split enforced by #3329.
  See [`CONFIG_SCHEMA.md` §Where config.toml is looked for](CONFIG_SCHEMA.html))

Recommended `config.toml`:

```toml
tier = "autonomous"
db = "~/.claude/ai-memory.db"
ollama_url = "http://localhost:11434"
embed_url = "http://localhost:11434"
embedding_model = "nomic_embed_v15"
llm_model = "gemma4:e4b"
cross_encoder = true
default_namespace = "main"

[mcp]
profile = "full"
```

## The 7-step recipe

Set the DB path once so the rest of the recipe doesn't have to repeat
it:

```bash
export AI_MEMORY_DB=~/.claude/ai-memory.db
```

### Step 1 — Generate the operator keypair

The operator key is the Ed25519 keypair that signs governance rule
mutations. Without it, `rules enable / disable / remove / add` all
refuse with `governance.no_operator_key`. Read-only verbs (`list`,
`check`) work unsigned.

```bash
ai-memory rules keygen
```

Output:

```
Ed25519 operator key generated: <fingerprint> -> <key-dir>/operator.key
{
  "fingerprint": "...",
  "path": ".../operator.key",
  "public_path": ".../operator.key.pub"
}
```

No file move is required. `rules keygen` writes the operator keypair to
the singleton location `<config-dir>/ai-memory/operator.key{,.pub}`
(parent of the per-agent `keys/` directory), and every consumer resolves
it there: the verify path (`rules_store::resolve_operator_pubkey`) reads
the singleton directly, and the mutation verbs (`add` / `enable` /
`disable` / `remove` / `sign-seed`) fall back to it automatically when
no key is staged under `keys/` (closed by #800 Gap #6 and #822). A fresh
`keygen` followed immediately by `enable` just works.

Files written by `keygen`, and where each lives:

| File | Location | Mode | Purpose |
|---|---|---|---|
| `operator.key` | `<config-dir>/ai-memory/` (singleton) | `0600` | 32-byte Ed25519 seed (private — guard it) |
| `operator.key.pub` | `<config-dir>/ai-memory/` (singleton) | `0644` | Base64url public verifier |
| `daemon.priv` / `daemon.pub` | `<config-dir>/ai-memory/keys/` | `0600` / `0644` | Per-daemon agent identity (separate from the operator key) |

### Step 2 — Sign the seed rules

R001–R004 ship in the `governance_rules` table with `enabled=0` and
`attest_level='unsigned'`. `sign-seed` flips them to
`attest_level='operator_signed'` and populates `signature_b64`. It does
**not** enable them — that's step 3.

```bash
ai-memory rules sign-seed
```

Output (one block per rule):

```json
{
  "rules": [
    { "id": "R001", "attest_level": "operator_signed", "signed_now": true },
    { "id": "R002", "attest_level": "operator_signed", "signed_now": true },
    { "id": "R003", "attest_level": "operator_signed", "signed_now": true },
    { "id": "R004", "attest_level": "operator_signed", "signed_now": true }
  ],
  "signed_now": 4
}
```

The seed rules and what they enforce:

| Rule | Kind | Refuses |
|---|---|---|
| R001 | `filesystem_write` | Any write under `/tmp/**` |
| R002 | `filesystem_write` | Any write under `/var/tmp/**` |
| R003 | `filesystem_write` | Any write under `/private/tmp/**` (macOS realpath of `/tmp`) |
| R004 | `process_spawn` | `cargo` when free disk is under 20 GiB |

### Step 3 — Enable each rule

```bash
for r in R001 R002 R003 R004; do
  ai-memory rules enable --id "$r" --sign
done
```

Each enable prints the full rule JSON with `enabled: true` and a
populated `signature_b64`. The `--sign` flag is mandatory for mutation
verbs — see the `governance.no_operator_key` error path if the operator
key isn't on disk.

### Step 4 — Smoke-test Form 7 enforcement

```bash
# Should REFUSE under R001 (writes to /tmp blocked)
ai-memory rules check \
  --kind filesystem_write \
  --payload '{"path":"/tmp/foo.txt"}' \
  --agent-id smoke-test
# → {"decision":"refuse","reason":"...no /tmp writes...","rule_id":"R001"}

# Should ALLOW (path outside the refused set)
ai-memory rules check \
  --kind filesystem_write \
  --payload "{\"path\":\"$HOME/.local-runs/foo.txt\"}" \
  --agent-id smoke-test
# → {"decision":"allow"}
```

If both return as expected, Form 7 is live.

### Step 5 — Start the curator daemon

The curator is the autonomous upkeep loop. It runs Form 1 background
sweeps (post-write dedup detection on rows the in-process write-path
already saw), Form 5 freshness-decay sweeps, Form 6 auto-classify
backfills on rows that arrived before a namespace's `auto_classify`
policy was set, and Rule-5 consolidation. The `--max-ops` flag caps
LLM-invoking operations per cycle.

```bash
mkdir -p ~/Library/Logs/ai-memory   # macOS; Linux uses ~/.local/state/ai-memory/log

ai-memory curator --daemon \
  --interval-secs 300 \
  --max-ops 100 \
  >> ~/Library/Logs/ai-memory/curator.log 2>&1 &
```

For permanent operation across reboot, skip the manual launch above and
use the OS service manager — see [§"Making it permanent"](#making-it-permanent)
below.

### Step 6 — (Optional) Start the reflection-pass curator

The reflection-pass curator clusters co-recalled `Observation` memories
and synthesises typed `Reflection` memories with `reflects_on`
provenance. It runs at a longer interval than the main curator (the
LLM work per cycle is heavier).

```bash
ai-memory curator --reflect --all-namespaces \
  --interval-secs 1800 \
  --max-depth 3 \
  >> ~/Library/Logs/ai-memory/curator-reflect.log 2>&1 &
```

The `--max-depth` flag is the curator-side reflection-depth ceiling.
Per-namespace `max_reflection_depth` policy is enforced on top — this
flag refuses to propose reflections that would exceed an
operator-supplied cap so the curator never burns an LLM round-trip on a
doomed write.

### Step 7 — Per-namespace standard memory (Forms 2 + 6) and process env vars (Form 5)

These are two distinct activation mechanisms because they live in two
different parts of the system.

**Form 5 — process env vars on the MCP server + curator daemon**

Form 5 is opt-in via three independent env vars read by the substrate
at hot-path checkpoints. Set them on both the MCP server invocation
(so writes get auto-confidence and shadow observations) and the
curator daemon (so the decay sweep runs):

| Env var | Effect |
|---|---|
| `AI_MEMORY_AUTO_CONFIDENCE=1` | Per-source-namespace baseline confidence derived from calibration history rather than caller-supplied default |
| `AI_MEMORY_CONFIDENCE_SHADOW=1` | Side-by-side record of caller-supplied vs. system-derived confidence into `confidence_shadow_observations` |
| `AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE=1.0` | Optional sampling knob (0.0 → 1.0); defaults to a low fraction so existing installs don't explode the side-channel volume |
| `AI_MEMORY_CONFIDENCE_DECAY=1` | Exponential freshness decay applied at recall time; the curator sweeps stale rows in the background |

For the MCP server launched by Claude Code, set them in the MCP entry
of `~/.claude.json`:

```json
{
  "mcpServers": {
    "memory": {
      "command": "ai-memory",
      "args": ["--db", "~/.claude/ai-memory.db", "mcp", "--tier", "autonomous"],
      "env": {
        "AI_MEMORY_AUTO_CONFIDENCE": "1",
        "AI_MEMORY_CONFIDENCE_SHADOW": "1",
        "AI_MEMORY_CONFIDENCE_DECAY": "1"
      }
    }
  }
}
```

For the curator daemon under launchd / systemd, add the same three
variables to the `EnvironmentVariables` dict in the plist (macOS) or
the `Environment=` lines of the unit (Linux) — see
[§"Making it permanent"](#making-it-permanent).

> **LLM key wiring (cloud-LLM curator daemons).** If `[llm]` points at a
> cloud backend (OpenRouter, xAI, OpenAI, …), the curator daemon needs the
> API key too — otherwise it resolves `key_source=error`, the LLM client is
> disabled, and every cycle reports `tagged=0` **silently**. A service
> manager does **not** inherit your login-shell exports: launchd's GUI
> domain and systemd service units never see an `OPENROUTER_API_KEY` /
> `XAI_API_KEY` you `export` from `~/.zshrc` or `~/.bashrc`. Use one of:
> - **`[llm].api_key_file = "…/openrouter-api.key"` (mode `0400`)** —
>   recommended; env-independent and identical across launchd/systemd.
> - the key var inside the plist `EnvironmentVariables` dict / unit
>   `Environment=` line (shown below), which the daemon *does* inherit.

**Forms 2 and 6 — namespace standard memory with `GovernancePolicy`**

A namespace standard is a regular memory whose `metadata.governance`
field carries the policy. `memory_namespace_set_standard` points a
namespace at that memory's id. The full `GovernancePolicy` surface
relevant to Batman:

| Field | Form | Value to flip on |
|---|---|---|
| `auto_atomise` | 2 | `true` |
| `auto_atomise_mode` | 2 | `"synchronous"` (vs. `"deferred"` or `"off"`) |
| `auto_atomise_threshold_cl100k` | 2 | e.g. `512` (tokens; below this, no atomisation) |
| `auto_atomise_max_atom_tokens` | 2 | e.g. `256` |
| `auto_classify_kind` | 6 | `"regex_then_llm"` (or `"regex_only"`) |
| `max_reflection_depth` | recursive-learning | e.g. `3` (default ceiling) |

Two paths to set this:

**Option A — via the MCP `memory_namespace_set_standard` tool (recommended)**

From any connected MCP agent (or `ai-memory mcp` stdio call), first
create the policy memory with the governance shape, then point the
namespace at it:

```jsonc
// 1. memory_store
{
  "namespace": "main",
  "title": "batman-active standard for main",
  "content": "Namespace standard: Form 2 sync atomise + Form 6 regex+LLM classify.",
  "metadata": {
    "governance": {
      "auto_atomise": true,
      "auto_atomise_mode": "synchronous",
      "auto_atomise_threshold_cl100k": 512,
      "auto_atomise_max_atom_tokens": 256,
      "auto_classify_kind": "regex_then_llm",
      "max_reflection_depth": 3,
      "write": "owner",
      "promote": "any",
      "delete": "owner",
      "approver": "human",
      "inherit": true
    }
  }
}
// → returns {"id": "<UUID>"}

// 2. memory_namespace_set_standard
{ "namespace": "main", "id": "<UUID-from-step-1>" }
```

**Option B — via SQL (last resort, bypasses validation)**

```bash
sqlite3 "$AI_MEMORY_DB" <<'SQL'
-- replace with a freshly-minted UUID
INSERT OR REPLACE INTO namespace_meta(namespace, standard_id, updated_at)
VALUES ('main', '<uuid-of-policy-memory>', datetime('now'));
SQL
```

The `write/promote/delete/approver/inherit` keys are the v0.6.x
operator governance policy and remain required by the validator
(`memory_namespace_set_standard` will refuse a payload missing them).
Repeat per namespace you want Batman-active.

## Verification

After steps 1–7, verify Batman-active state in one block:

```bash
# 1. Rules enabled + signed
ai-memory rules list --json | jq '[.result[] | {id, enabled, attest_level}]'
# Expect: all 4 enabled=true, attest_level="operator_signed"

# 2. Curator processes alive
pgrep -fl ai-memory
# Expect: at least the curator --daemon line; reflection-pass if you started it

# 3. Form 7 enforcement live (negative test)
ai-memory rules check --kind filesystem_write \
  --payload '{"path":"/tmp/x"}' --agent-id verify
# Expect: {"decision":"refuse","rule_id":"R001"}

# 4. Namespace standards populated (Forms 2 + 6)
sqlite3 "$AI_MEMORY_DB" \
  "SELECT namespace, standard_id FROM namespace_meta WHERE standard_id IS NOT NULL;"
# Expect: a row per Batman-active namespace, standard_id = the policy memory's UUID

# 5. Form 5 env vars wired into the MCP launch
python3 -c "
import json
cfg = json.load(open('$HOME/.claude.json'))
env = cfg.get('mcpServers', {}).get('memory', {}).get('env', {})
needed = ['AI_MEMORY_AUTO_CONFIDENCE', 'AI_MEMORY_CONFIDENCE_SHADOW', 'AI_MEMORY_CONFIDENCE_DECAY']
print({k: env.get(k, 'MISSING') for k in needed})
"
# Expect: {'AI_MEMORY_AUTO_CONFIDENCE': '1', 'AI_MEMORY_CONFIDENCE_SHADOW': '1', 'AI_MEMORY_CONFIDENCE_DECAY': '1'}
```

The acceptance suite at
[`scripts/batman-mode-acceptance.sh`](../scripts/batman-mode-acceptance.sh)
codifies all of the above into 22+ checks across the seven forms +
upkeep + permanence. Run it after each activation step to see what's
green and what's still dormant.

## Making it permanent

The operator key, signed/enabled rules, and namespace policies all live
on disk (key) or in SQLite (rules + namespace_standards) and survive
reboot. The curator daemon does not — it needs the OS service manager.

### macOS — launchd LaunchAgent

`~/Library/LaunchAgents/dev.alphaone.ai-memory.curator.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.alphaone.ai-memory.curator</string>

  <key>ProgramArguments</key>
  <array>
    <string>/Users/YOU/.local/bin/ai-memory</string>
    <string>--db</string>
    <string>/Users/YOU/.claude/ai-memory.db</string>
    <string>curator</string>
    <string>--daemon</string>
    <string>--interval-secs</string>
    <string>300</string>
    <string>--max-ops</string>
    <string>100</string>
  </array>

  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/Users/YOU/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
    <key>HOME</key>
    <string>/Users/YOU</string>
    <!-- Cloud-LLM curator: the GUI launchd domain does NOT inherit a shell
         `export OPENROUTER_API_KEY` / `XAI_API_KEY`. Prefer pointing
         [llm].api_key_file at a 0400 key file in config.toml (env-free); or,
         if you must use an env var, declare it HERE so the daemon inherits it:
    <key>OPENROUTER_API_KEY</key>
    <string>sk-or-…</string>  -->
  </dict>

  <key>RunAtLoad</key><true/>

  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key><false/>
    <key>Crashed</key><true/>
  </dict>

  <key>ThrottleInterval</key><integer>30</integer>

  <key>StandardOutPath</key>
  <string>/Users/YOU/Library/Logs/ai-memory/curator.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/YOU/Library/Logs/ai-memory/curator.log</string>

  <key>ProcessType</key><string>Background</string>
  <key>Nice</key><integer>5</integer>
</dict>
</plist>
```

Load:

```bash
launchctl bootstrap "gui/$(id -u)" \
  ~/Library/LaunchAgents/dev.alphaone.ai-memory.curator.plist

launchctl print "gui/$(id -u)/dev.alphaone.ai-memory.curator" \
  | grep -E '(state|pid) ='
```

Unload (when you want to stop):

```bash
launchctl bootout "gui/$(id -u)/dev.alphaone.ai-memory.curator"
```

For the optional reflection-pass curator, duplicate the plist as
`dev.alphaone.ai-memory.curator-reflect.plist` with `--reflect
--all-namespaces --interval-secs 1800` swapped into ProgramArguments.

### Linux — systemd user unit

`~/.config/systemd/user/ai-memory-curator.service`:

```ini
[Unit]
Description=ai-memory autonomous curator
After=network.target

[Service]
Type=simple
ExecStart=%h/.local/bin/ai-memory \
  --db %h/.claude/ai-memory.db curator --daemon \
  --interval-secs 300 --max-ops 100
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
StandardOutput=append:%h/.local/state/ai-memory/log/curator.log
StandardError=append:%h/.local/state/ai-memory/log/curator.log
Restart=on-failure
RestartSec=30s
Nice=5

[Install]
WantedBy=default.target
```

Load:

```bash
mkdir -p ~/.local/state/ai-memory/log
systemctl --user daemon-reload
systemctl --user enable --now ai-memory-curator.service
systemctl --user status ai-memory-curator.service
```

For reboot-survival on a headless box, also run
`loginctl enable-linger $USER` so user services run without a login
session.

## Rollback

To return to Batman-capable-but-inactive:

```bash
# Stop the daemons
launchctl bootout "gui/$(id -u)/dev.alphaone.ai-memory.curator" 2>/dev/null
launchctl bootout "gui/$(id -u)/dev.alphaone.ai-memory.curator-reflect" 2>/dev/null
# Linux: systemctl --user disable --now ai-memory-curator.service

# Disable rules
for r in R001 R002 R003 R004; do
  ai-memory rules disable --id "$r" --sign
done

# (Optional) Detach the namespace standards (Forms 2 + 6 revert to
# the permissive defaults) — via MCP `memory_namespace_clear_standard`,
# or directly:
sqlite3 "$AI_MEMORY_DB" \
  "UPDATE namespace_meta SET standard_id = NULL WHERE namespace = 'main';"

# (Optional) Unset the Form 5 env vars (AI_MEMORY_AUTO_CONFIDENCE /
# AI_MEMORY_CONFIDENCE_SHADOW / AI_MEMORY_CONFIDENCE_DECAY) from the
# MCP entry in ~/.claude.json and the curator service definition.
```

The operator key on disk is left alone — keep it, rotate it via a fresh
`ai-memory rules keygen` if you suspect compromise, or `rm` it if you
genuinely want to retire the operator role on this node. Disabled rules
remain in the database with their signatures intact; `enable` flips
them back on without re-signing.

## Form-by-form activation map

| Form | What it does | After this recipe |
|---|---|---|
| 1 — Online dedup-and-synthesis | Already in MCP write path | ACTIVE (autonomous tier) |
| 2 — Synchronous atomise-before-embed | Already in MCP write path | ACTIVE **on MCP stdio + sqlite, with a wired curator** (see "What Form 2 actually requires") |
| 3 — Multi-step ingest | Already in MCP write path | ACTIVE |
| 4 — Citations + source-URI + atom-grain | Already in store schema | ACTIVE |
| 5 — Confidence + freshness decay | Curator daemon + the three `AI_MEMORY_*CONFIDENCE*` process env vars | ACTIVE |
| 6 — MemoryKind auto-classify | Namespace `auto_classify_kind` policy | ACTIVE (curator backfills idle rows) |
| 7 — Agent-EXTERNAL governance | Operator key + R001–R004 enabled + `serve`/curator daemon | ACTIVE (substrate-INTERNAL write paths + the four agent-EXTERNAL daemon wire-points; shipped v0.7.0 per [#760](https://github.com/alphaonedev/ai-memory-mcp/issues/760)) |

The qualifier on Form 7 is no longer a version gate. Two surfaces are
wired:

- **Substrate-internal** — any path that calls `memory_store` /
  `memory_link` / `memory_delete` / `memory_archive` /
  `memory_consolidate` / `memory_replay`, gated pre-write by
  `GOVERNANCE_PRE_WRITE`.
- **Agent-EXTERNAL** — wired in v0.7.0 (issue
  [#760](https://github.com/alphaonedev/ai-memory-mcp/issues/760)) at
  four daemon-side boundaries, each calling `wire_check::check` BEFORE
  the external action proceeds: skill-manifest emission
  (`FilesystemWrite`, `src/mcp/tools/skill_export.rs`), federation peer
  POST (`NetworkRequest`, `src/federation/sync.rs`), hooks subprocess
  spawn (`ProcessSpawn`, `src/hooks/executor.rs`), and LLM HTTP
  (`NetworkRequest`, `src/llm.rs`). The daemon's `bootstrap_serve`
  installs the single `GOVERNANCE_PRE_ACTION` closure that consults the
  operator-signed `governance_rules` table; a Deny verdict halts the
  operation, it does not merely log it.

Two limits this does **not** cover, which you own:

1. **Daemon-only arming.** A stdio `ai-memory mcp` process never
   installs `GOVERNANCE_PRE_ACTION` (by design — CLI/one-shot ops stay
   unimpeded), so the agent-EXTERNAL gate is live only under the
   `serve`/curator daemon you stood up in Step 5. Capable ≠ active per
   process.
2. **The harness's own tools.** Claude Code's `Bash` / `Write` outside
   the substrate are not substrate-intercepted. Enforce the same rules
   at that boundary with a `PreToolUse` hook that shells out to
   `ai-memory rules check`; the
   [cookbook recipe](../cookbook/agent-external-governance/)
   documents the pattern.

## Resolved: keygen ↔ enable key-path resolution

Earlier v0.7.0 builds had a path mismatch: `rules keygen` wrote the
operator key to the singleton `<config-dir>/ai-memory/operator.key`,
but the mutation verbs only looked under `<config-dir>/ai-memory/keys/`,
so a fresh `keygen` + `enable` refused with
`governance.no_operator_key` unless you mirrored the files by hand.

This is fixed. `load_operator_signing_key_from_dir`
(`src/cli/rules.rs`) now resolves the operator key across three
layouts in order — `keys/operator.priv`+`operator.pub` (legacy pair),
`keys/operator.key`+`.pub` (staged-under-keys), then the parent-dir
singleton `<config-dir>/ai-memory/operator.key`+`.pub` that `keygen`
actually writes (#800 Gap #6). `rules sign-seed` applies the same
precedence (#822). No `mv` workaround is needed.

## Performance overhead (native Rust `attest_sign`)

Under `asi-hard` cryptographic write attestation (`v1.0.1`, `#10728`), using the compiled native Rust `attest_sign` binary keeps store P95 overhead at **`+8.404 ms`** (pure Ed25519 sign mean **`+0.48 ms`**, **`25.6×`** faster than per-write Python subprocess signing at `+214.94 ms`), with recall P95 overhead at **`+2.779 ms`** (Linux) and **`+0.166 ms`** (Apple Silicon) and unsigned writes refused fail-closed with HTTP `403`. Always install `attest_sign` into a permanent binary directory (`~/.local/bin/` or `/usr/local/bin/`).

## Related documentation

- [`docs/guides/performance-tuning.md`](guides/performance-tuning.md) — bare-metal SQLite, PostgreSQL 19.0, and Batman Mode tuning guide
- [`docs/benchmarks/v1.0.0-ga-benchmark-suite.md`](benchmarks/v1.0.0-ga-benchmark-suite.md) — full reproducible benchmark suite & peer-review replay commands
- [`docs/governance.md`](governance.html) — operator-facing governance index (modes, where to read what)
- [`docs/policy-engine.md`](policy-engine.html) — 7th-form policy engine deep-dive (substrate-authoritative rules)
- [`docs/governance/agent-action-rules.md`](governance/agent-action-rules.html) — agent-action rule catalogue
- [`docs/internal/batman-framework-audit.md`](internal/batman-framework-audit.html) — adversarial audit that drove the Forms 1–6 + 7th-form closeout wave (PR #753)
- [`docs/internal/v070-feature-inventory.md`](internal/v070-feature-inventory.html) — canonical post-wave feature inventory
- [`docs/atomisation.md`](atomisation.html) — Form 2 internals
- [`docs/multistep-ingest.md`](multistep-ingest.html) — Form 3 internals
- [`docs/provenance.md`](provenance.html) — Form 4 internals
- [`docs/confidence-calibration.md`](confidence-calibration.html) — Form 5 internals
- [`docs/memory-kind-vocab.md`](memory-kind-vocab.html) — Form 6 internals
