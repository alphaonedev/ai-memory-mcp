// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SAL mutation outcomes, verification reports, governance enums, and federation constants.

use serde::{Deserialize, Serialize};

use crate::models::{Memory, Tier};

/// #9946 — Per-batch outcome returned by [`crate::store::MemoryStoreArchivePortability::import_archived`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArchiveImportOutcome {
    /// Rows newly inserted into `archived_memories`.
    pub written: usize,
    /// Rows skipped because an archived row with the same `id` already existed.
    pub skipped: usize,
}

/// v0.7.0 Wave-3 Continuation 3 (Phase 20) — action class threaded
/// through the governance enforce surface. Mirrors
/// `crate::models::GovernedAction` but lives at the SAL layer so the
/// trait isn't forced to import the models crate's enum at every site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovernedAction {
    Store,
    Delete,
    Promote,
    /// v0.7.0 L1-8: `memory_reflect` approval gate.
    Reflect,
}

impl GovernedAction {
    /// Stable lowercase tag for the `pending_actions.action_type`
    /// column + log lines.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Delete => "delete",
            Self::Promote => "promote",
            Self::Reflect => "reflect",
        }
    }
}

impl From<crate::models::GovernedAction> for GovernedAction {
    fn from(value: crate::models::GovernedAction) -> Self {
        match value {
            crate::models::GovernedAction::Store => Self::Store,
            crate::models::GovernedAction::Delete => Self::Delete,
            crate::models::GovernedAction::Promote => Self::Promote,
            crate::models::GovernedAction::Reflect => Self::Reflect,
        }
    }
}

/// v0.7.0 Wave-3 Continuation 3 (Phase 20) — outcome of a single
/// governance approval call. Mirrors the legacy
/// `crate::db::ApproveOutcome` so the trait surface and the sqlite
/// `db::*` free-function path can share a wire shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproveOutcome {
    /// The action transitioned to `approved` and is ready for the
    /// caller to execute its payload.
    Approved,
    /// The action remains `pending` (Consensus quorum not yet met).
    /// `votes` is the count of unique voters; `quorum` is the target.
    Pending { votes: usize, quorum: u32 },
    /// The vote was rejected. `reason` is human-readable.
    Rejected(String),
}

/// v1.0.0 #3448 — outcome of a single governance REJECT (veto) call.
///
/// Mirrors [`crate::storage::RejectOutcome`] (#3388) so the trait surface and
/// the sqlite `db::*` free-function path share a wire shape, exactly as
/// [`ApproveOutcome`] does for approve. `Refused` is about the CALLER (not an
/// eligible approver — the row is untouched and still `pending`); `Rejected`
/// is about the ACTION (vetoed, now `rejected`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectOutcome {
    /// No `pending` row with this id (absent, or already decided). Surfaces as
    /// the 404 "not found or already decided" envelope, NOT as a refusal.
    NotFound,
    /// The caller is not an eligible approver under this action's namespace
    /// policy; the pending action is UNCHANGED.
    Refused(String),
    /// The pending action was vetoed and is now `rejected`.
    Rejected,
}

/// Partial-update payload. `None` means "leave this field alone" —
/// serde `Option<Option<T>>` gymnastics are out of scope for v0.6.0.0.
#[derive(Debug, Default, Clone)]
pub struct UpdatePatch {
    pub title: Option<String>,
    pub content: Option<String>,
    pub tier: Option<Tier>,
    pub namespace: Option<String>,
    pub tags: Option<Vec<String>>,
    pub priority: Option<i32>,
    pub confidence: Option<f64>,
    pub metadata: Option<serde_json::Value>,
    /// v0.7.0 Provenance Gap 2 (#906) — opt-in source_uri patch.
    /// `None` leaves the stored value untouched (COALESCE semantics
    /// on the SQL layer). `Some("scheme:payload")` rewrites the row's
    /// `source_uri` verbatim (rename / scheme migration / bad-data
    /// correction). Validated via `crate::validate::validate_source_uri`
    /// before reaching the storage layer; the storage layer trusts the
    /// patch as already-validated.
    pub source_uri: Option<String>,
    /// v1.0.0 #1834 — opt-in claim-bitemporal `valid_until` patch. `None`
    /// leaves the stored value untouched (COALESCE on the SQL layer); `Some(v)`
    /// closes or moves the claim's VALID interval. `valid_from` is IMMUTABLE
    /// (never in this patch — the genesis assertion instant). Validated via
    /// `crate::validate::validate_valid_at` before reaching storage.
    pub valid_until: Option<String>,
    /// v0.7.0 #1423 — opt-in expires_at patch. Pre-#1423 the postgres
    /// PUT handler silently dropped `body.expires_at` because this
    /// field didn't exist on the patch — `UpdateMemory.expires_at`
    /// flowed in from the wire, the postgres `app.store.update`
    /// branch built an `UpdatePatch` without it, and the SQL UPDATE
    /// never touched the `expires_at` column. `None` leaves stored
    /// value untouched (COALESCE semantics on the SQL layer);
    /// `Some(s)` where `s` is an RFC3339 timestamp string rewrites
    /// it. Validated by the handler / caller before reaching storage.
    pub expires_at: Option<String>,
    /// v0.8.0 Pillar 2 (#1726) — opt-in lifecycle transition target.
    /// `None` leaves the stored `lifecycle_state` untouched; `Some(state)`
    /// requests the transition, enforced against the stored state via
    /// [`crate::models::LifecycleState::can_transition_to`] in the adapter
    /// update path (an illegal edge — e.g. `open → done`, or a move out of
    /// a terminal — surfaces as [`StoreError::InvalidTransition`] → HTTP
    /// 409). A request equal to the stored state is an idempotent no-op.
    pub lifecycle_state: Option<crate::models::LifecycleState>,
    /// v1.1.0 (#10838) — opt-in authority origin patch. Non-operators cannot
    /// set `OperatorDirective` or promote a tainted (`ExternalUntrusted` /
    /// `PeerAgent`) memory upward.
    pub authority_origin: Option<crate::models::AuthorityOrigin>,
    /// v1.1.0 (#10838) — optional caller-verified operator decision supplied by
    /// the HTTP/MCP layer (e.g. `is_admin_caller_trusted`), so the storage
    /// `FOR UPDATE` transaction enforces the cryptographically attested admin
    /// verdict rather than trusting raw `ctx.agent_id` (eliminates both
    /// non-recall-visible `Quarantined`/`Contaminated` bypass and TOCTOU).
    /// `None` preserves the storage-layer fallback for direct SAL callers.
    pub authority_origin_operator_verified: Option<bool>,
    /// v1.1.0 (#10835) — opt-in full-replacement falsifiers patch. `None`
    /// leaves stored falsifiers untouched; `Some(list)` replaces them.
    pub falsifiers: Option<Vec<crate::models::Falsifier>>,
}

/// #1727 (v0.8.0) — stable action label for the
/// [`crate::store::MemoryStoreBatchEmbed::undo_in_place_edit`] governance / `PermissionDenied`
/// envelope. Single SSOT so the sqlite + postgres adapters cannot drift
/// (and the hardcoded-literal gate stays green).
pub const UNDO_IN_PLACE_EDIT_ACTION: &str = "undo_in_place_edit";

/// v1.0.0 #3175 — the `action` an [`StoreError::PermissionDenied`]
/// envelope names when [`crate::store::MemoryStoreSafety::execute_pending_action`] refuses an
/// approver-on-behalf laundering attempt (S5-H4).
pub const EXECUTE_PENDING_ACTION: &str = "execute_pending_action";

/// #4023 — the `action` an [`StoreError::PermissionDenied`] envelope names when
/// [`crate::store::MemoryStoreFederation::merge_inbound_authorized`] refuses a federation merge whose
/// locked row sits outside the pushing peer's namespace scope.
pub const FEDERATION_MERGE_INBOUND: &str = "federation_merge_inbound";
/// #9140 — capability tag of the default (refusing)
/// [`crate::store::MemoryStoreIdentity::federation_nonce_claim`].
pub const FEDERATION_NONCE_CLAIM_CAPABILITY: &str = "FEDERATION_NONCE_CLAIM";

/// #4447 — the `action` of the [`StoreError::PermissionDenied`] envelope the
/// `apply_remote_*_authorized` methods return when the in-transaction re-check
/// refuses a federation by-id write (one per lane).
pub const FEDERATION_APPLY_DELETION: &str = "federation_apply_deletion";
/// See [`FEDERATION_APPLY_DELETION`] (`archives[]`).
pub const FEDERATION_APPLY_ARCHIVE: &str = "federation_apply_archive";
/// See [`FEDERATION_APPLY_DELETION`] (`restores[]`).
pub const FEDERATION_APPLY_RESTORE: &str = "federation_apply_restore";
/// See [`FEDERATION_APPLY_DELETION`] (`links[]`).
pub const FEDERATION_APPLY_LINK: &str = "federation_apply_link";

/// #1727 (v0.8.0) — outcome of an [`crate::store::MemoryStoreBatchEmbed::undo_in_place_edit`]
/// call: enough before/after detail to render a dry-run diff and to
/// confirm an applied undo.
///
/// `applied` is `true` only when the live row was actually re-written
/// from the `in_place_edit` snapshot. It is `false` for a dry-run
/// preview (the diff is populated, nothing is written) AND for the
/// "no snapshot to undo" case (the before/after fields then mirror the
/// live row unchanged — see [`crate::store::MemoryStoreBatchEmbed::undo_in_place_edit`]).
///
/// `after_version` is `Some(before_version + 1)` on an applied undo
/// (the in-place update path bumps `version` monotonically) and `None`
/// otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoOutcome {
    /// `true` iff the live row was re-written from the snapshot.
    pub applied: bool,
    /// The memory id the undo targeted.
    pub id: String,
    /// `version` of the live row BEFORE the undo (the value the apply
    /// asserts as `expected_version`).
    pub before_version: i64,
    /// `version` of the live row AFTER an applied undo
    /// (`before_version + 1`), or `None` on a dry-run / no-op.
    pub after_version: Option<i64>,
    /// Live row's title BEFORE the undo.
    pub before_title: String,
    /// Title the undo restores (from the snapshot); equal to
    /// `before_title` when there is no snapshot.
    pub after_title: String,
    /// Live row's content BEFORE the undo.
    pub before_content: String,
    /// Content the undo restores (from the snapshot); equal to
    /// `before_content` when there is no snapshot.
    pub after_content: String,
}

/// Report produced by `verify`.
///
/// **Important**: as of v0.6.0 neither the SQLite nor the Postgres
/// adapter performs cryptographic signature verification. `verify()`
/// is a structural-integrity check only (empty fields / missing
/// metadata keys / schema-level sanity). The \`signature_verified\`
/// flag reports whether real signature verification was performed —
/// always \`false\` today; will flip to \`true\` once Task 1.4 (signed
/// memories) lands. Callers MUST NOT treat \`integrity_ok: true\`
/// as a trust signal; only \`signature_verified: true\` carries that
/// weight. (#302 item 5.)
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub memory_id: String,
    pub integrity_ok: bool,
    pub findings: Vec<String>,
    /// True iff the adapter performed a real cryptographic signature
    /// verification and it passed. `SQLite` (#10040 NOTICE 4c / E-3, #10111):
    /// the in-row seal verifies against the owner's out-of-database anchored
    /// key (current or retired within its validity window) AND the one
    /// row-attestation verifier finds no defect in the store. `PostgreSQL`
    /// reports false until its attestation funnel lands (#10040 C-9).
    pub signature_verified: bool,
    /// v0.9.0 G8 (#1825) — `Some(true)` when the row's `cid` was verified
    /// against its stored `cid_genesis` pre-image and matched; `Some(false)`
    /// when the recomputed BLAKE3 address did NOT match (partial corruption
    /// of `cid` or `cid_genesis`); `None` when no cid check ran (`cid IS
    /// NULL`, or `cid_genesis IS NULL` — e.g. a forgotten row's erased
    /// pre-image). This is PARTIAL-corruption detection only, NOT
    /// at-rest forgery-evidence (a consistent re-forge of both columns
    /// passes — see [`crate::identity::cid`]).
    pub cid_ok: Option<bool>,
    /// v0.9.0 G8 (#1825) — a human-readable `stored … recomputed …`
    /// description when `cid_ok == Some(false)`, else `None`.
    pub cid_mismatch: Option<String>,
}

/// v0.7.0 Continuation 6 — filter shape for [`crate::store::MemoryStoreCognition::verify_link`].
///
/// Mirrors the wire shape of `POST /api/v1/links/verify`: callers can
/// scope the verify by `(source_id, target_id)` (the canonical link
/// composite key minus relation, which is rarely known up-front), or by
/// the rowid-style `link_id` when the cert harness already has it. At
/// least one of `(source_id, target_id)` OR `link_id` MUST be set —
/// adapters return [`StoreError::InvalidInput`] otherwise.
///
/// `target_id` is optional even when `source_id` is set: an unset
/// `target_id` requests the first outbound link from `source_id`,
/// matching the cert harness's "verify a link this memory authored"
/// posture.
#[derive(Debug, Clone, Default)]
pub struct VerifyFilter {
    /// Source memory id. Required unless `link_id` is set.
    pub source_id: Option<String>,
    /// Target memory id. Optional when `source_id` is set — the adapter
    /// resolves the first outbound link from `source_id`.
    pub target_id: Option<String>,
    /// Internal link rowid. When set, takes precedence over
    /// `(source_id, target_id)`. Format is adapter-specific.
    pub link_id: Option<String>,
}

/// v0.7.0 Continuation 6 — report produced by [`crate::store::MemoryStoreCognition::verify_link`].
///
/// Wire shape mirrors what the cert harness expects from
/// `POST /api/v1/links/verify`: `{verified, attest_level,
/// signature_present, observed_by}`. `verified` is `true` iff the link
/// row was found AND, when a signature is present, the adapter ran a
/// real cryptographic verify against the enrolled peer public key.
/// `attest_level` is the link's stored level (`unsigned` |
/// `self_signed` | `peer_attested`) — same vocabulary as the SQLite
/// `db::create_link_signed` write path. `signature_present` is `true`
/// when the link carries a signature blob; `observed_by` is the agent
/// id that signed (or `None` for unsigned).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyLinkReport {
    /// Source memory id of the link that was verified.
    pub source_id: String,
    /// Target memory id of the link that was verified.
    pub target_id: String,
    /// Relation tag (e.g. `"related_to"`).
    pub relation: String,
    /// True when the link exists AND, if a signature is present, the
    /// signature verifies against the enrolled peer key. False when the
    /// link is missing OR the signature is present but does not verify.
    pub verified: bool,
    /// Attest level stored on the row: `unsigned` | `self_signed` |
    /// `peer_attested`.
    pub attest_level: String,
    /// True when the row carries a signature blob.
    pub signature_present: bool,
    /// Agent id that signed the row, or `None` for unsigned links.
    pub observed_by: Option<String>,
    /// #3064 — `valid_from` of the link row, surfaced as MCP
    /// `memory_verify.signed_at` on a successful *cryptographic*
    /// re-verify (`verified && signature_present`). `None` when the row
    /// is unsigned / unverified (matches the sqlite MCP handler).
    /// `serde(default)` so older JSON without the field still
    /// deserializes (PERF-15 / additive Option).
    #[serde(default)]
    pub signed_at: Option<String>,
    /// Diagnostic findings — non-fatal observations populated by the
    /// adapter (e.g. "signature blob present but no enrolled peer key
    /// for observed_by"). Empty on a clean verify.
    pub findings: Vec<String>,
}

/// #3064 batch B — one inbound `reflects_on` dependent of an
/// invalidated reflection. Wire `{id, namespace}` on MCP/HTTP
/// `memory_dependents_of_invalidated`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidationDependent {
    /// Dependent memory id (the `source_id` of the `reflects_on` edge).
    pub id: String,
    /// Namespace of that dependent row.
    pub namespace: String,
}

/// #3064 batch C — one outbound `reflects_on` edge for export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundReflectsOn {
    /// Target memory id of the `reflects_on` edge.
    pub target_id: String,
    /// Stored `attest_level` (`unsigned` when the column is NULL).
    pub attest_level: String,
    /// Edge `created_at` (canonical micros+Z on postgres).
    pub created_at: String,
}

/// #10142 — a reflection memory and its outbound `reflects_on` edges, both
/// proven visible and unsealed inside ONE read snapshot before any at-rest
/// decryption.
#[derive(Debug, Clone)]
pub struct ReflectionExportBundle {
    /// The verified unsealed reflection memory.
    pub reflection: Memory,
    /// Outbound `reflects_on` edges whose target memories were verified visible
    /// and unsealed in the same read snapshot.
    pub edges: Vec<OutboundReflectsOn>,
}

/// #3064 batch D — one I4 replay union row (link + transcript
/// metadata, no decompressed blob). HTTP fetches content via
/// [`crate::store::MemoryStoreCognition::fetch_transcript_content`] under the verbose rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTranscriptEntry {
    /// Memory id the I2 link was discovered through.
    pub memory_id: String,
    /// Transcript row id.
    pub transcript_id: String,
    /// Transcript namespace (K9 permission scope).
    pub namespace: String,
    /// Transcript `created_at` (sqlite TEXT rfc3339; postgres
    /// TIMESTAMPTZ rendered with `DateTime::to_rfc3339`, matching
    /// sqlite `transcripts::store` — not `render_canonical_utc`).
    pub created_at: String,
    /// Compressed blob size in bytes.
    pub compressed_size: i64,
    /// Decompressed size in bytes.
    pub original_size: i64,
    /// Optional span start into the decompressed transcript.
    pub span_start: Option<i64>,
    /// Optional span end into the decompressed transcript.
    pub span_end: Option<i64>,
}
