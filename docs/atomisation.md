---
layout: doc
---
# Atomisation substrate primitive (v0.7.0 WT-1)

The v0.7.0 WT-1 wave ships substrate-native **atomisation**: a curator
pass that decomposes a long memory into 2-10 atomic propositions,
writes each atom as a first-class memory carrying an `atom_of`
back-pointer plus a signed `derives_from` edge, and archives the
parent so recall surfaces the atoms in its place. The decomposition is
auditable end-to-end — the parent → atoms chain ships inside the
forensic bundle alongside two `atomisation_complete` `signed_events`
rows so an offline reviewer reconstructs the lineage without DB access.

## Why it exists

Long-form memories (post-mortems, transcripts, structured notes)
recall poorly against pointed agent queries because FTS5 and the
HNSW embedding both blur over content that spans many propositions.
Splitting the long body into atom-sized rows lets recall match the
specific claim the agent asked about while preserving the parent in a
read-only archived state — and the substrate, not the application,
owns the discipline. The `derives_from` edge keeps lineage intact for
audit; the `atom_of` foreign key keeps the structural chain queryable
without joining through a relation table.

## Flow

```
insert long memory  →  curator (resolved LLM + tiktoken-rs)  →  N atoms
       │                       │                                  │
       │                       │                                  ├─→ atom_of = parent_id (FK)
       │                       │                                  ├─→ MemoryLink(derives_from, signed)
       │                       │                                  └─→ pre/post_store hook chain fires per atom
       │                       │
       │                       └──→ signed_events: atomisation_complete (×1 per atomisation)
       │
       └─→ archived_at stamped, atomised_into = N (separate transaction)
```

1. **Insert.** A normal `memory_store` write lands in the substrate.
2. **Curator.** The `LlmCurator` in
   [`src/atomisation/curator.rs`](../crates/ai-memory-engine/src/atomisation/curator.rs)
   issues a Gemma 4 prompt and validates the response per the
   `tiktoken-rs` `cl100k_base` token budget (default
   `DEFAULT_ATOM_TOKENS = 200` per atom; callers may pass
   `max_atom_tokens` in `[MIN_ATOM_TOKENS = 50, MAX_ATOM_TOKENS =
   1000]`). Malformed JSON responses retry up to the per-mode retry
   budget with exponential backoff (100 ms → 500 ms → 2500 ms); the
   final failed attempt collapses to `CuratorFailed` (no silent retry
   storm — the audit-honest STOP is deliberate). Token-budget
   enforcement is fail-soft: atoms ≤ 25% over budget are accepted
   with a warn log, grossly over-budget atoms are dropped
   (`enforce_token_budget`).
3. **Per-atom write.** Each atom is written as its own
   `MemoryKind::Observation` row inside a fresh transaction so the
   `pre_store` / `post_store` / `pre_link` / `post_link` hook chain
   fires per atom. A governance refusal mid-batch surfaces with the
   refused atom index; prior atoms stay committed (they were valid
   writes by themselves).
4. **Archive.** The parent is archived in a *separate* transaction
   after the last atom commits — `archived_at` stamped via
   `metadata.atomisation_archived_at`, `atomised_into` set to the atom
   count. Splitting the archive write is deliberate: the per-atom
   hooks fire on a live parent, so the WT-1-C resolver can still walk
   the chain during hook callbacks.

## Operator interfaces

Three operator-facing surfaces drive the same engine, gated for
different latency / consent profiles.

### Namespace policy (auto)

The `auto_atomise` field on
[`crate::models::GovernancePolicy`](../crates/ai-memory-core/src/models/namespace.rs)
enables the WT-1-D pre_store hook
([`src/hooks/pre_store/auto_atomise.rs`](../crates/ai-memory-engine/src/hooks/pre_store/auto_atomise.rs)).
On sqlite, when the namespace policy resolves to `Deferred`, eligible
writes enqueue a curator pass on a **bounded, single-consumer background
worker** ([`src/background/atomise_worker.rs`](../crates/ai-memory-engine/src/background/atomise_worker.rs)).
That path returns before the curator finishes; worker failures are logged
rather than propagated as write failures. `Synchronous` on MCP stdio runs
the curator inline. HTTP + sqlite uses the deferred path even when the
namespace requests `Synchronous`; a postgres-backed daemon does not run
the atomiser. Operators opt in per namespace; the default is off.

Three requirements are load-bearing at v1.0.0 (#2983-#2987):

* **auto_atomise requires a wired curator.** `LlmCurator` is the only
  production `Curator` impl, so on a daemon with no `[llm]` backend (or
  with `AI_MEMORY_INFERENCE_EGRESS` refusing the resolved target) the
  knob is dead: the write lands whole and reports
  `atomise_outcome: "skipped_no_curator"`. A **loopback Ollama satisfies
  the certified loopback-only egress posture**. `ai-memory doctor` has an
  **Atomisation Curator** section for this, and the daemon WARNs at boot.
* **Form-2 "atoms before the response returns" is an MCP-stdio + sqlite
  property.** The HTTP `POST /api/v1/memories` funnel always runs
  DEFERRED and reports the divergence honestly
  (`atomise_mode_configured` + `atomise_mode_reason: "deferred_on_http"`).
* **The atomiser is sqlite-bound.** A postgres-backed daemon reports
  `atomise_outcome: "skipped_backend_unsupported"` at the enqueue site
  and never falls through to a sqlite handle.

See the [Form 2 transport/backend table](batman-active-mode.html#what-form-2-actually-requires-v100-2983-2987)
for the exact response tokens. A postgres daemon with a curator reports
`atomise_mode: "off"`, `atomise_mode_reason: "backend_unsupported"`, and
`atomise_outcome: "skipped_backend_unsupported"`; without a curator it
omits the atomisation disposition. Its `capabilities.atomisation` marks
`tool`, `cli`, `auto`, and `curator` as `"unsupported_on_postgres"` and
includes `unsupported_on_postgres: true` plus `unsupported_reason`.
The **Atomisation Curator** note in `ai-memory doctor` states the same
MCP-stdio + sqlite limit. [Issue #8255](https://github.com/alphaonedev/ai-memory-mcp/issues/8255)
tracks the PostgreSQL port; its milestone remains the operator's decision.

When a store response reports an atomisation disposition, it carries
`atomise_mode` (the mode that ACTUALLY ran)
and `atomise_outcome`; when the mode that ran differs from the configured
one, `atomise_mode_configured` + `atomise_mode_reason` say why. The
bounded worker's queue depth is `AI_MEMORY_ATOMISE_QUEUE_CAPACITY`
(default 256); a full queue drops the job with a counted WARN and an
honest `skipped_queue_full` token — never a write failure.

`ai-memory store` fires the same hook (v1.0.0 #3402). Pre-#3402 the CLI
one-shot was exempt, which meant the SAME namespace standard was
half-applied depending on the surface: its ACL half was enforced on the
CLI, its `auto_atomise` half was not. The CLI now resolves the curator
through the same ladder `ai-memory atomise` uses and reports the same
`atomise_mode` / `atomise_outcome` tokens (in `--json`, and as an
`auto_atomise: mode=... outcome=...` stderr note otherwise). A one-shot
process has no daemon to defer to, so a `deferred` namespace runs the
same bounded single-consumer worker in-process and joins it before the
command exits; a `keyword`-tier host, a missing `[llm]` backend or an
egress refusal still degrade to `skipped_no_curator` with the durable
text untouched.

### MCP tool (interactive)

The `memory_atomise` tool (Family::Power, WT-1-C) decomposes a memory
by id in the foreground. Returns
`{source_id, atom_ids, atom_count, archived_at}` on success. A second
call without `force_re_atomise=true` returns the existing atom ids as
an informational envelope (`already_atomised: true`). Smart-tier
gated: keyword-tier daemons refuse with `TIER_LOCKED` before any DB
read.

### CLI (batch)

`ai-memory atomise <memory_id>` (WT-1-F) is the operator-side wrapper:
same tier gating, same curator construction, stable exit codes (0
success, 1 informational (already-atomised / source-too-small),
2 not-found, 3 tier-locked, 4 curator-failed, 5 governance-refused,
6 db-error / signer-error, 7 depth-exceeded). `--force` re-atomises a previously-
atomised source; old atoms are retained, `atomised_into` updates to
the fresh count. `--json` emits structured envelopes for shell
pipelines.

## Schema

Three columns and one link relation:

| Column / relation                | Direction          | Set by       |
|----------------------------------|--------------------|--------------|
| `memories.atom_of`               | atom → parent (FK) | atomiser     |
| `memories.atomised_into`         | parent → count     | atomiser     |
| `metadata.atomisation_archived_at` | parent timestamp | atomiser     |
| `MemoryLinkRelation::DerivesFrom`| atom → parent edge | atomiser     |

`atom_of` is a structural foreign key (schema v36); the
`derives_from` edge is the signed audit anchor (Ed25519 over the
canonical CBOR `SignableLink` bytes). The two duplicate each other
deliberately — the FK keeps `atom_of` queries cheap; the signed edge
keeps the relationship verifiable offline.

## LlmCurator

The production curator is `LlmCurator<OllamaClient>` in
[`src/atomisation/curator.rs`](../crates/ai-memory-engine/src/atomisation/curator.rs):

- **Model.** Gemma 4 (E2B at smart tier). The prompt is pinned in
  `CURATOR_SYSTEM_PROMPT` and surfaces the
  envelope `2 ≤ N ≤ 10 atoms, ≤ max_atom_tokens` directly to the LLM
  so a malformed response is rare.
- **Token budget.** Validated post-response with
  `tiktoken_rs::cl100k_base` (`enforce_token_budget`). Atoms within
  25% of the budget are accepted fail-soft with a warn log; atoms
  more than 25% over are dropped so a pathological response cannot
  pollute the store. The accepted range for `max_atom_tokens` is
  `[50, 1000]` (`MIN_ATOM_TOKENS` / `MAX_ATOM_TOKENS`), default
  `DEFAULT_ATOM_TOKENS = 200`.
- **Audit-honest STOP.** Malformed JSON responses retry up to the
  per-mode retry budget (deferred 3 / synchronous 1), re-sending the
  original prompt verbatim with exponential backoff; the final
  failure collapses to `CuratorFailed` rather than looping. This is
  deliberate: silent retries hide a real prompt drift and burn token
  budget without operator consent.

## Recall semantics

Default recall surfaces atoms in place of the archived parent. The
SQL guard from WT-1-E is shared by `recall`, `recall_hybrid`, and
`search`:

```sql
AND NOT (
  m.atomised_into IS NOT NULL AND m.atomised_into > 0
  AND json_extract(m.metadata, '$.atomisation_archived_at') IS NOT NULL
)
```

The guard fires only when **both** signals are present (a partial-
state row — e.g. a crash between the column flip and the metadata
write — still surfaces under default recall so the operator can
recover the situation). The `include_archived = true` argument to
`recall` / `recall_hybrid` disables the filter; the forensic export
path uses it so an auditor sees the full chain.

## Forensic preservation

`ai-memory export-forensic-bundle --memory-id <id>` walks both
directions of the atomisation chain: from a parent id it folds in
every atom row; from an atom id it folds in the parent. The bundle
manifest carries an `AtomisationEnvelope` on each touched memory
(`atomised_into`, `archived_at`, `atom_ids`, `atom_of`) so the
auditor reconstructs the structure from a single envelope. Two
`atomisation_complete` `signed_events` rows ship in the bundle's
signed-events directory so the Ed25519 chain re-verifies offline.

The `--include-atomisation-chain=false` flag drops the chain
enrichment when an auditor only needs the canonical post-atomisation
surface and not the historical record.

## Synchronous mode

v0.7.x Form 2 (issue #755, Batman framework alignment) adds an
opt-in `AutoAtomiseMode::Synchronous` namespace policy variant. The
default behaviour (`Deferred`, equivalent to the WT-1-D semantics
above) remains unchanged; operators who need Batman's exact "decompose
THEN embed" order set the policy explicitly.

### Resolution table

| `auto_atomise` | `auto_atomise_mode` | Effective behaviour |
|----------------|---------------------|---------------------|
| `None` / `false` | any              | Off (no atomisation) |
| `Some(true)`     | `None`           | Deferred (legacy WT-1-D) |
| `Some(true)`     | `Some(Off)`      | Off (explicit disable wins) |
| `Some(true)`     | `Some(Deferred)` | Deferred (explicit) |
| any              | `Some(Synchronous)` | Synchronous (Form 2 path) |

### What changes in Synchronous mode

On **MCP stdio + sqlite**, with a wired curator and an eligible source,
a successful `Synchronous` atomisation follows this sequence:

1. The MCP `memory_store` handler SKIPS source embedding (the
   `Synchronous`-policy branch in `src/mcp/tools/store/mod.rs`).
2. `run_synchronous_auto_atomise` runs the curator pass INSIDE the
   handler, BEFORE the response returns.
3. Atoms are inserted as first-class memories on the standard write
   path; each gets its normal embed-on-insert pass.
4. The source memory is archived with `atomised_into = N` and
   `metadata.atomisation_archived_at = <RFC3339>` BEFORE the response
   returns — recall sees the atoms immediately, not the source blob.
5. The response envelope carries `atomise_mode: "synchronous"` and
   `atomise_outcome: "atomised" | "skipped_*" | "failed"` so the
   caller can verify the substrate did what the policy asked for.

### When to choose which mode

This comparison describes successful atomisation on sqlite through MCP
stdio. HTTP requests remain deferred, and PostgreSQL has no atomisation
engine. Inspect `atomise_outcome`: a skip or failure does not promise an
atom set. Failure atomicity is tracked separately in
[issue #8256](https://github.com/alphaonedev/ai-memory-mcp/issues/8256).

| Concern | Deferred (default) | Synchronous (Form 2) |
|---------|--------------------|----------------------|
| `memory_store` latency | ≤ 5% overhead | curator-bound (seconds) |
| Source visible until curator runs | Yes (as one blob) | No (atoms surface immediately) |
| Decompose-before-embed order | No (source embedded first) | Yes |
| Recall semantics post-write | Eventually atoms; source covers gap | Atoms only |
| Curator-failure blast radius | Notify-class (logged) | Notify-class (logged, source still committed unembedded) |

Pick `Synchronous` when an agent's next `memory_recall` MUST see
atom-grained results without waiting for the worker thread (e.g. a
hot batch-ingest path where the agent re-queries inside the same
agent turn). Pick `Deferred` when `memory_store` latency matters
more than recall freshness — the worker thread will catch up within
a few seconds in the steady state.

### Configuration

Set the policy on a namespace standard's `metadata.governance` blob:

```json
{
  "governance": {
    "write": "any",
    "auto_atomise_mode": "synchronous",
    "auto_atomise_threshold_cl100k": 500,
    "auto_atomise_max_atom_tokens": 200,
    "auto_atomise_max_retries": 1
  }
}
```

The threshold + max-atom-tokens fields are shared with the deferred
path; the only new field on the wire is `auto_atomise_mode`. Federation
peers running pre-Form-2 v0.7.0 deserialise the absent field as `None`
and fall back to the legacy `auto_atomise` boolean resolution, so no
replication drift occurs during a phased rollout.

### Synchronous-mode latency envelope (Cluster-F PERF-5)

When `auto_atomise_mode = "synchronous"`, the curator round-trip runs
INSIDE the operator's `memory_store` call. The curator-retry budget
therefore directly inflates the worst-case `memory_store` latency
envelope by the per-retry exponential backoff (100 ms → 500 ms →
2500 ms).

The substrate splits the retry budget by execution mode so the
Synchronous envelope stays tight without compromising the deferred
path's resilience:

| Mode | Default retries | Total attempts | Worst-case extra latency |
|------|-----------------|----------------|--------------------------|
| Deferred (worker thread) | 3 | 4 | n/a (off the hot path) |
| Synchronous (`pre_store`) | **1** | 2 | ~100 ms backoff |

The Synchronous default of **1** retry (the `AtomiserConfig::sync_curator_max_retries`
compiled default) caps the worst-case at a single backoff (100 ms).
Operators who need higher resilience on a specific Synchronous-mode
namespace at the cost of longer envelopes override per-namespace via
`auto_atomise_max_retries`:

```json
{
  "governance": {
    "auto_atomise_mode": "synchronous",
    "auto_atomise_max_retries": 3
  }
}
```

Setting `auto_atomise_max_retries: 3` restores the pre-Cluster-F
behaviour (4 total attempts, up to ~3.1 s extra envelope). The
deferred path ignores this override; it always uses
`AtomiserConfig::curator_max_retries` (default 3) since it runs on the
bounded background worker rather than inside the operator's call.

## See also

- [Cookbook recipe — basic flow](../cookbook/atomisation/01-basic-flow.sh) — hermetic end-to-end reproduction (no LLM).
- [`tests/atomisation/`](../tests/it_sqlite_kg_engine/atomisation) — acceptance suite pinning curator + engine semantics.
- [`tests/auto_atomise/`](../tests/it_pg_residual/auto_atomise) — pre_store hook coverage (WT-1-D).
- [`tests/form_2_synchronous_atomise.rs`](../tests/it_sqlite_kg_engine/form_2_synchronous_atomise.rs) — Form 2 synchronous-mode acceptance tests (#755).
- [`tests/wt1c_mcp_atomise.rs`](../tests/it_sqlite_mcp/wt1c_mcp_atomise.rs) — MCP tool wire shape.
