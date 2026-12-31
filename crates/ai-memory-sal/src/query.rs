// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SAL transaction handle, query filters, possession proofs, and import DTOs.

use crate::caller_context::CallerContext;
use crate::error::{StoreError, StoreResult};
use crate::models::{Memory, MemoryLink, Tier};
use crate::traits::MemoryStore;

/// A unit-of-work handle. Acquired via `MemoryStore::begin_transaction`.
///
/// Closing semantics:
/// - Calling `commit()` finalizes the transaction and releases the
///   handle.
/// - Dropping without commit aborts (rollback).
/// - `Drop::drop` is best-effort; adapters that can fail at rollback
///   time MUST log but NOT panic.
#[async_trait::async_trait]
pub trait Transaction: Send {
    /// Commit the transaction. On success the handle is consumed.
    async fn commit(self: Box<Self>) -> StoreResult<()>;
    /// Explicitly roll back. Same effect as drop but surfaces any
    /// backend error to the caller.
    async fn rollback(self: Box<Self>) -> StoreResult<()>;
}

/// v1.0.0 #2580 — one exact `metadata.<key> == "<value>"` narrowing pair
/// for the [`Filter::metadata_eq`] axis.
///
/// Semantics are deliberately NARROW and identical on every adapter: the
/// row matches iff its `metadata` object carries `key` at the TOP LEVEL
/// with a JSON **string** value byte-equal to `value`. A numeric, null,
/// array, object, or absent value never matches — exactly the Rust
/// predicate `m.metadata.get(key).and_then(Value::as_str) == Some(value)`
/// that the pre-#2580 `memory_load_family` postgres branch applied
/// in-process over a 1000-row prefetch.
///
/// Adapter implementations:
/// - postgres → `metadata @> jsonb_build_object($k::text, $v::text)`,
///   served by the pre-existing `memories_metadata_gin` GIN index
///   (measured 0.29 ms vs 17.8 ms for the non-indexable
///   `metadata->>'family' = $v` shape on the 8k-row Atlas corpus).
/// - sqlite → `EXISTS (SELECT 1 FROM json_each(memories.metadata)
///   WHERE json_each.key = ? AND json_each.value = ? AND json_each.type
///   = 'text')`, mirroring the sibling `tags_any` `json_each` fragment.
///
/// Both bind the KEY as a query parameter (never string-interpolated into
/// a JSON path), so no key value can alter the shape of the predicate.
///
/// **Fail-closed contract for callers.** This axis is a performance
/// pushdown, never the sole correctness gate. A caller that relies on the
/// narrowing MUST re-apply the equivalent Rust predicate to the returned
/// rows — the same belt-and-suspenders discipline
/// [`crate::store::MemoryStoreCore::list`]'s postgres implementation uses for the
/// scope=private visibility clause. That makes the pushdown STRICTLY
/// NARROWING: a hypothetical adapter that ignored the axis could then
/// only DEGRADE (return fewer rows), never widen the result set with rows
/// the caller did not ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataEq {
    /// Top-level `metadata` object key.
    pub key: String,
    /// Required JSON-string value at `key`.
    pub value: String,
}

impl MetadataEq {
    /// Build a narrowing pair.
    #[must_use]
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }

    /// True when `mem`'s metadata satisfies this pair. The canonical
    /// in-process twin of the SQL predicate every adapter pushes down —
    /// callers use it for the mandatory fail-closed re-check.
    #[must_use]
    pub fn matches(&self, mem: &crate::models::Memory) -> bool {
        mem.metadata
            .get(&self.key)
            .and_then(serde_json::Value::as_str)
            == Some(self.value.as_str())
    }
}

/// v1.0.0 #3464 — run the full DURABLE bind handshake through a `MemoryStore`
/// for a caller that HOLDS the candidate private key.
///
/// The SAL twin of `storage::prove_possession_with_conn`: issue a challenge,
/// sign it, consume it, verify. Not a bypass — the public key is DERIVED from
/// `signing_key`, so it can only mint a proof for a key the caller holds.
///
/// # Errors
///
/// Propagates the adapter's issue/consume failures, and fails closed if the
/// freshly-issued challenge cannot be consumed.
pub async fn prove_possession_via_store(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    agent_id: &str,
    signing_key: &ed25519_dalek::SigningKey,
) -> StoreResult<crate::identity::pubkey_bind::PossessionProof> {
    use crate::identity::pubkey_bind::{PossessionProof, sign_bind_challenge};
    let pubkey_b64 = crate::identity::keypair::encode_public_base64(&signing_key.verifying_key());
    let issuer = crate::identity::sentinels::DAEMON_PRINCIPAL;
    let issued = store
        .issue_pubkey_bind_challenge(ctx, agent_id, &pubkey_b64, issuer)
        .await?;
    let signature = sign_bind_challenge(signing_key, &issued);
    let taken = store
        .consume_pubkey_bind_challenge(ctx, agent_id, &issued.nonce_b64)
        .await?
        .ok_or_else(|| StoreError::InvalidInput {
            detail: "bind challenge expired before it could be answered".to_string(),
        })?;
    PossessionProof::verify_challenge_response(taken, agent_id, &pubkey_b64, &signature).map_err(
        |e| StoreError::InvalidInput {
            detail: crate::errors::msg::pubkey_bind_refused(e),
        },
    )
}

/// Filter shape passed to `list` / `search` / `recall`. Each field
/// narrows the result set; `None` / empty means "don't narrow on this
/// axis".
///
/// #3294 / API-07 — `#[non_exhaustive]` so a later axis is a
/// non-breaking change. In-crate literals MUST use
/// `..Default::default()` (or `..Filter::default()`); a missing `..`
/// is a compile error, which is the cascade this pin prevents.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct Filter {
    pub namespace: Option<String>,
    pub tier: Option<Tier>,
    pub tags_any: Vec<String>,
    pub agent_id: Option<String>,
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    pub until: Option<chrono::DateTime<chrono::Utc>>,
    /// v1.0.0 #1834 — claim-bitemporal AS-OF: RFC3339 point in VALID-time.
    /// Narrows to claims asserted to hold at this instant (`valid_from <=
    /// valid_at` AND `valid_until` unset-or-`> valid_at`, end-exclusive).
    /// DISTINCT from `since`/`until` (which bound `created_at`). `None` = no
    /// valid-time filter.
    pub valid_at: Option<String>,
    /// v1.1.0 #10817 — filter live memories whose indexed `memories.review_due_at`
    /// is present and `<= review_due_before` (canonical RFC 3339 UTC).
    pub review_due_before: Option<String>,
    pub limit: usize,
    /// v1.0.0 #1876 — OFFSET for paged listing over a STABLE-ordered source.
    /// Both adapters order by `priority DESC, updated_at DESC, id ASC` (a
    /// UNIQUE `id` final tiebreak — `build_list_query` on sqlite, the
    /// `COLLATE "C"` clause on postgres), so a static source paged by
    /// incrementing `offset` by the prior page length walks the full result
    /// set with NO skips or duplicates. Threaded into each backend's
    /// `LIMIT ... OFFSET` bind. Defaults to `0` (`#[derive(Default)]`), so
    /// every existing `..Filter::default()` / `..Default::default()` call
    /// site is byte-identical. Set by the migrate paginator
    /// (`crate::migrate`); the recall path leaves it at 0.
    pub offset: usize,
    /// v1.0.0 #2167 §3 — the live embedder's space fingerprint for a
    /// semantic `recall_hybrid`. `Some(fp)` gates every stored vector
    /// against `fp` so recall never scores a vector from a different
    /// embedding space (sqlite via `cosine_similarity_space_checked`;
    /// postgres via the `AND embedding_space = $fp` SQL predicate).
    /// `None` = keyword-only / no active embedder (gate skipped —
    /// semantic scoring is moot without an active space). Threaded via
    /// `Filter` (not a new positional trait param) so the many existing
    /// `recall_hybrid` call sites that build a `Filter` are unchanged.
    /// Set ONLY on the recall path; ignored by `list` / `search`.
    pub active_embedding_space: Option<String>,
    /// v1.0.0 #2580 — exact top-level `metadata.<key> == "<value>"`
    /// narrowing, pushed into SQL by BOTH adapters. `None` = no narrowing
    /// (byte-identical to pre-#2580 behaviour on every existing call
    /// site, which construct `Filter` with `..Default::default()` or an
    /// explicit `metadata_eq: None`).
    ///
    /// Honoured by `list` on both backends. See [`MetadataEq`] for the
    /// exact semantics and the MANDATORY caller-side fail-closed
    /// re-check.
    pub metadata_eq: Option<MetadataEq>,
    /// v1.0.0 #3185 / #3127 — exact `memories.source_uri` narrowing on
    /// the keyword-search path (sqlite `db::search_with_source_uri`,
    /// postgres `PostgresStore::search_with_source_uri`). `None` = no
    /// narrowing (byte-identical to every pre-fix `search` call site,
    /// which construct `Filter` with `..Default::default()`).
    ///
    /// Honoured by `search` on both adapters. Ignored by `list` /
    /// `recall_hybrid` — those surfaces do not expose a source_uri
    /// filter. Empty string is treated as `None` by the HTTP parser
    /// before it reaches this field.
    pub source_uri: Option<String>,
    /// v1.0.0 — skip the `recall_hybrid` access-ledger append.
    ///
    /// Default `false` (`#[derive(Default)]`): SAL / MCP / CLI callers
    /// that invoke `recall_hybrid` directly still get one observation
    /// per returned row (#3180 postgres twin of the sqlite SAL append).
    /// Set `true` ONLY when the caller will record the POST-filter set
    /// itself — the HTTP postgres handler applies form-4 / kinds /
    /// rerank / session-recency AFTER `recall_hybrid` returns, then
    /// writes the ledger under the `recall_id` echoed in the response.
    /// Without this flag, HTTP postgres double-counted every hit
    /// (SAL append + handler append, two `recall_id`s) and the access
    /// fold amplified recall 2× — the #3266 echo-amplifier class.
    /// Honoured by `recall_hybrid` on both adapters. Ignored by `list`
    /// / `search`. Existing `..Default::default()` call sites are
    /// byte-identical.
    pub skip_access_ledger: bool,
}

impl Filter {
    /// #3294 / API-22 — out-of-crate constructor twin of [`Default`].
    /// Integration tests and downstream cannot use a struct literal on a
    /// `#[non_exhaustive]` type (E0639); they call this then assign fields.
    /// In-crate literals still use `Filter { ..Default::default() }`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// The core trait. Every backend implements this; ai-memory's HTTP /
/// MCP / CLI handlers depend only on `dyn MemoryStore`.
///
/// ## SAL-level scope=private visibility (issue #910, 2026-05-19)
///
/// Every query method that returns [`Memory`] rows MUST drop rows the
/// caller cannot see per the scope=private rule. The canonical
/// predicate is `is_visible_to_caller`; the resolved principal is
/// [`CallerContext::effective_principal`]. Adapter implementations
/// apply this filter post-fetch (correctness-equivalent to a SQL
/// WHERE clause for limit-bounded result sets) so a caller
/// authenticated as `bob` cannot enumerate `alice`'s scope=private
/// rows by ANY query path — list, search, recall_hybrid, get,
/// find_paths, list_memories_updated_since, export_memories, etc.
///
/// This is the load-bearing enforcement surface (per pm-v3,
/// memory `cd8ede94`); the handler-level filters in
/// `src/handlers/memories_query.rs` + `src/handlers/kg.rs` are
/// kept as belt-and-suspenders defense-in-depth.
///
/// Future trait additions: any new query method that returns
/// `Memory` (or memory ids that resolve to memories) MUST inherit
/// this filter — either by accepting a `&CallerContext` and routing
/// through `is_visible_to_caller`, or by documenting an
/// admin-/operator-only contract that bypasses the filter.
/// #10400 — Input to [`crate::store::MemoryStoreArchivePortability::import_rows`]: one atomic admin import
/// batch (memories, links, and optional `memory_atom_columns[]` sidecar).
#[derive(Debug, Clone)]
pub struct AdminImportRequest {
    /// Authenticated admin caller (`X-Agent-Id` after `require_admin`).
    pub caller: String,
    /// Raw wire memories (before restamp / attestation reconcile / validation / governance).
    pub memories: Vec<Memory>,
    /// Links to restore inside the same transaction.
    pub links: Vec<MemoryLink>,
    /// Optional `memory_atom_columns[]` sidecar entries (already bundle-checked).
    pub atom_entries: Vec<crate::sal_portability_dto::AtomColumnsDto>,
    /// #10402 — Optional `agent_lineage` records to stage & verify atomically
    /// inside the same transaction (empty when omitted).
    pub agent_lineage: Vec<crate::sal_portability::dto_pure::LineageDto>,
    /// #10402 — Optional `signed_events` witness rows accompanying `agent_lineage`.
    pub signed_events: Vec<crate::sal_portability::dto_pure::SignedEventDto>,
    /// #10646 (`G-16`) — Quarantine imported rows lacking verified `agent_attested` provenance.
    pub quarantine_unverified: bool,
}

/// #10400 — Result of one committed [`crate::store::MemoryStoreArchivePortability::import_rows`] transaction.
#[derive(Debug)]
pub struct AdminImportOutcome {
    /// Number of memories imported.
    pub imported: usize,
    /// IDs of stored memories (for post-commit federation fan-out read-back).
    pub stored_ids: Vec<String>,
    /// Links landed (for post-commit federation fan-out).
    pub landed_links: Vec<MemoryLink>,
    /// Link restoration receipt (applied / lowered / relabeled / skipped / warnings).
    pub link_receipt: crate::sal_portability::link_restore_pure::LinkReceipt,
    /// Per-row non-fatal errors (validation, governance deny, forged sig, insert error).
    pub errors: Vec<String>,
    /// Rows parked pending governance approval.
    pub pending: Vec<serde_json::Value>,
    /// Count of unproven `_agents` pubkey bindings stripped (#3464).
    pub pubkey_bindings_stripped: usize,
    /// Absent `atom_of` parents summary when `atom_entries` was non-empty (#10411).
    pub atoms_absent: Option<crate::sal_portability_dto::AtomParentsAbsent>,
    /// #10402 — Number of `agent_lineage` rows staged when `agent_lineage` was provided.
    pub agent_lineage_staged: usize,
    /// #10402 — Number of `_agents` key bindings rebound from verified `agent_lineage`.
    pub lineage_rebound: usize,
    /// #10402 — Lineage rebind audit warnings (agent id + verified key fingerprint).
    pub lineage_warnings: Vec<String>,
    /// #10646 (`G-16`) — Memories landed `Quarantined` under `quarantine_unverified`.
    pub quarantined_unverified: usize,
}

/// #10402 — Input to [`crate::store::MemoryStoreArchivePortability::import_lineage`]: one atomic identity-lineage
/// restore batch (`_agents` memories carrying pre-strip claimed bindings, raw
/// `agent_lineage` records, and their `signed_events` witness rows).
#[derive(Debug, Clone)]
pub struct LineageImportRequest {
    /// Authenticated admin caller (`CallerContext::agent_id`).
    pub caller: String,
    /// `_agents` memories carrying pre-strip claimed `agent_pubkey` /
    /// `pubkey_bound_at` (stripped before insert per `#3464` and rebound ONLY
    /// from a verified `agent_lineage` chain walk).
    pub memories: Vec<Memory>,
    /// Raw `agent_lineage` DTOs to stage byte-for-byte.
    pub agent_lineage: Vec<crate::sal_portability::dto_pure::LineageDto>,
    /// Raw `signed_events` witness rows carrying the lineage payload hashes.
    pub signed_events: Vec<crate::sal_portability::dto_pure::SignedEventDto>,
}

/// #10402 — Result of one committed [`crate::store::MemoryStoreArchivePortability::import_lineage`] transaction.
#[derive(Debug, Clone, Default)]
pub struct LineageImportOutcome {
    /// Number of `agent_lineage` rows staged (including idempotent matches).
    pub agent_lineage_staged: usize,
    /// Number of `signed_events` witness rows staged (including idempotent matches).
    pub signed_events_staged: usize,
    /// Number of `_agents` key bindings rebound from verified `agent_lineage`.
    pub rebound: usize,
    /// Post-stage `LineageCheck` verdict label (`not_detected` / `revoked`).
    pub lineage_verdict: String,
    /// Rebind warnings naming each rebound agent id and verified key fingerprint.
    pub warnings: Vec<String>,
}
