# Lossless Chat-Compaction Anchors & 4-Way Continuity Protocol

> **Issue:** `#10842` (`v1.1.0`) — First-class lossless pre-compaction backing store and deterministic session-resume verification across SQLite and PostgreSQL 19.

## Problem Solved

When an AI chat harness (Claude Code, Antigravity, OpenClaw, Grok Bot, etc.) hits its context-window limit, it summarizes earlier conversation turns. Lossy summarization routinely drops or mutates:
- exact memory/issue/PR/commit IDs,
- exact file paths,
- operator approvals and architectural decisions,
- active constraints/limits (budgets, caps, forbidden paths),
- open obligations.

`ai-memory` solves this with **Ed25519-signed Compaction Snapshot Anchors** stored directly inside the existing `checkpoints` substrate (zero schema migration, 100% SQLite + PostgreSQL 19 parity, zero new MCP tool bloat within the `8,450`-token `tools/list` budget).

---

## Protocol Overview

### Step 1 — Persist Lossless Snapshot Right Before Compaction

Call `memory_checkpoint_create` with the optional `compaction_snapshot` object:

```json
{
  "namespace": "team/eng",
  "title": "Pre-compaction snapshot: Wave 1B-2",
  "compaction_snapshot": {
    "session_id": "sess-2026-12-29-w1b2",
    "thread_id": "thread-main",
    "exact_ids": ["mem-uuid-1", "PR-10842", "#10841"],
    "referenced_memory_ids": ["mem-uuid-1"],
    "paths": [
      "src/cli/witness.rs",
      "crates/ai-memory-core/src/models/compaction_anchor.rs"
    ],
    "decisions": [
      "Store compaction anchors in checkpoints.condition with SignableCheckpointResolutionV2",
      "Keep tools/list <= 8450 cl100k_base tokens"
    ],
    "approvals": [
      "v1.1.0 zero-cut scope approved by operator (#10846)"
    ],
    "active_limits": [
      "Zero schema migration bumps",
      "Zero /tmp or tmpfs writes"
    ],
    "open_obligations": [
      "Run live PostgreSQL 19 parity suite before pushing"
    ],
    "summary_hint": "Compacting before final verification run"
  }
}
```

What `ai-memory` does atomically:
1. Secret-screens and size-bounds every field (`<= 256` items per list, `<= 2048` bytes per item).
2. Fingerprints every visible referenced memory row (`content_sha256`, `version`, `lifecycle_state`, `updated_at`) and captures the current `signed_events` `(chain_head_seq, chain_head_hash)`.
3. Computes canonical `snapshot_sha256`, signs the anchor with Ed25519 (`SignableCheckpointResolutionV2`), and persists it in `checkpoints`.
4. Returns a compact **`anchor_id`** and verbatim summary token **`compaction_anchor_ref`** (`ai-memory:anchor:<anchor_id>:<sha16>`).

Embed `compaction_anchor_ref` verbatim in the lossy chat summary:

```text
Compaction Anchor: ai-memory:anchor:<anchor_id>:<sha16>
```

---

### Step 2 — Deterministic Restore on Resume (`memory_session_start` or `memory_checkpoint_verify`)

Pass `restore_anchor_id` to `memory_session_start` (MCP stdio or `POST /api/v1/session/start` over HTTP on SQLite or PostgreSQL 19), or inspect an anchor directly with `memory_checkpoint_verify`:

```json
{
  "namespace": "team/eng",
  "restore_anchor_id": "<anchor_id>"
}
```

Both surfaces return a structured **`ContinuityVerificationReport`** (`compaction_restore` on `memory_session_start`, `continuity` on `memory_checkpoint_verify`) with the **formal 4-way continuity verdict**:

| Verdict (`verdict`) | `fail_closed` | `can_advance_cursor` | Meaning |
|---|---|---|---|
| `verified_match` | `false` | `true` | Anchor hash, Ed25519 signature, `signed_events` chain head, and every referenced memory match intact. Full lossless `snapshot` is restored. |
| `authorized_invalidation` | `false` | `true` | One or more referenced records changed or retired via a **valid signed transition** (`supersedes`, `kg_invalidate`, `memory_updated`, `memory_deleted`, or `d12_erasure_receipt`). Returns authorizing `event_seq`, `signer_id`, `transition_kind`, `lineage_preserved`, `predecessor_state` (`content_retained` \| `tombstoned_erased`), and `predecessor_id`. |
| `unauthorized_mismatch` | `true` | `false` | Anchor signature, snapshot hash, `signed_events` chain, or a referenced memory disagrees with **no** authorizing signed transition (tamper or silent corruption). **`snapshot` is withheld (`null`) — fail closed.** |
| `unknown_partial` | `true` | `false` | Verification incomplete due to `scope_partial`, missing anchor, unsigned anchor, visibility withholding, missing off-box witness, or unavailable verifying key. **Caller must not advance cursor.** |

#### Lineage Preservation vs. Content Destruction on `authorized_invalidation`

- **Lineage-preserving transitions** (`supersedes`, `kg_invalidate`, `memory_updated`):
  - `lineage_preserved: true`
  - `predecessor_state: "content_retained"`
  - `predecessor_id: "<memory_id>"` (plus `successor_id` on `supersedes`)
- **Content-destroying transitions** (`memory_deleted`, `d12_erasure_receipt` / GDPR crypto-erase):
  - `lineage_preserved: false`
  - `predecessor_state: "tombstoned_erased"`
  - `predecessor_id: "<memory_id>"`

---

## Reference Harness Adapters & Recipes

### 1. Claude Code (`PreCompact` Hook + `SessionStart` Resume)

Configure `.claude/settings.json` with a `PreCompact` hook that instructs the agent (or a local hook script) to mint a compaction anchor before window compression and inject the anchor reference into the session handoff:

```json
{
  "hooks": {
    "PreCompact": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "python3 scripts/harness/pre_compact_anchor.py"
          }
        ]
      }
    ]
  }
}
```

In your system prompt / `CLAUDE.md`, require:
1. Before compaction, call `memory_checkpoint_create` with `compaction_snapshot` populated with exact IDs, paths, decisions, approvals, active limits, and open obligations.
2. Copy the returned `compaction_anchor_ref` verbatim into the compaction summary.
3. On resume, call `memory_session_start(restore_anchor_id="<anchor_id>")` and refuse to proceed if `compaction_restore.fail_closed == true`.

### 2. Antigravity & OpenClaw (Checkpoint-Clear / Compaction Boundary)

At any task boundary or pre-compaction trigger:

```python
# Pseudocode for Antigravity / OpenClaw MCP client adapter
created = mcp.call_tool("memory_checkpoint_create", {
    "namespace": active_namespace,
    "title": f"compaction:{session_id}",
    "compaction_snapshot": {
        "session_id": session_id,
        "exact_ids": tracked_ids,
        "paths": modified_paths,
        "decisions": recorded_decisions,
        "approvals": operator_approvals,
        "active_limits": guardrails,
        "open_obligations": pending_tasks,
    },
})
summary_header = f"Compaction Anchor: {created['compaction_anchor_ref']}"

# On next turn / fresh window:
resumed = mcp.call_tool("memory_session_start", {
    "namespace": active_namespace,
    "restore_anchor_id": created["anchor_id"],
})
restore = resumed["compaction_restore"]
if restore["fail_closed"]:
    raise RuntimeError(f"Compaction continuity failed closed: {restore['verdict']}")
if restore["verdict"] == "authorized_invalidation":
    reconcile_changes(restore["authorizing_transitions"])
```

### 3. Hosted / Non-Hook Harnesses (Grok Bot & Prompt-Driven Agents)

For hosted chat interfaces that do not expose a native pre-compaction hook, include this compact skill prompt block in the agent's standing instructions:

```text
PRE-COMPACTION PROTOCOL (MANDATORY):
1. Whenever context usage nears summarization or before issuing a handoff summary, call
   `memory_checkpoint_create` with `compaction_snapshot` containing:
   - `session_id`
   - `exact_ids` (all memory UUIDs, issue/PR numbers, commit SHAs)
   - `paths` (all touched/relevant absolute or repo-relative paths)
   - `decisions` & `approvals`
   - `active_limits` & `open_obligations`
2. Paste the returned `compaction_anchor_ref` (`ai-memory:anchor:<id>:<sha>`) verbatim at the top
   of your summary.
3. Whenever you see `ai-memory:anchor:<id>:<sha>` in a summary, immediately call
   `memory_session_start(restore_anchor_id="<id>")`.
   - If `verdict == "verified_match"`, trust the restored lossless fields verbatim.
   - If `verdict == "authorized_invalidation"`, inspect `authorizing_transitions` and
     `predecessor_state` before acting on invalidated records.
   - If `fail_closed == true` (`unauthorized_mismatch` or `unknown_partial`), STOP and alert
     the operator — do NOT advance the workflow cursor.
```
