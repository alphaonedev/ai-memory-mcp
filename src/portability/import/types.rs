// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared types, constants, and row-normalisation helpers for Portability-v2 import.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use serde::Serialize;

use crate::storage::ConflictMode;

/// `tracing` target for every importer WARN (the
/// `federation_receive::ATTESTATION_TRACE_TARGET` const precedent —
/// pm-v3.1 no-hardcoded-literals).
pub(super) const IMPORT_TRACE_TARGET: &str = "portability::import";

/// #10646 (`G-16`) — metadata key recording why an imported row landed
/// [`crate::models::LifecycleState::Quarantined`].
pub const IMPORT_QUARANTINE_REASON_KEY: &str = "quarantine_reason";

/// #10646 (`G-16`) — structured quarantine reason stamped on unverified
/// imported rows when `--quarantine-unverified` / `quarantine_unverified` is enabled.
pub const IMPORT_QUARANTINE_REASON_UNVERIFIED: &str = "import_unverified";

/// #10646 (`G-16`) — strip untrusted inbound node-local containment overlays
/// (`contaminated` / `quarantined` + `metadata.contamination`) on import unless
/// the operator explicitly requested preserving source state (`preserve_overlay`).
pub fn normalise_import_overlay(mem: &mut crate::models::Memory, preserve_overlay: bool) -> bool {
    if preserve_overlay {
        return false;
    }
    crate::models::crdt_merge::normalise_inbound_node_local_overlay(mem)
}

/// #10646 (`G-16`) — quarantine an imported row whose destination-reconciled
/// attestation is not `agent_attested` when `quarantine_unverified` is enabled.
///
/// Returns `true` if the row was transitioned to [`crate::models::LifecycleState::Quarantined`].
pub fn quarantine_if_unverified_import(
    mem: &mut crate::models::Memory,
    quarantine_unverified: bool,
) -> bool {
    if !quarantine_unverified || mem.lifecycle_state == crate::models::LifecycleState::Tombstoned {
        return false;
    }
    let attested = mem
        .metadata
        .get(crate::models::field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str)
        == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str());
    if attested {
        return false;
    }
    mem.lifecycle_state = crate::models::LifecycleState::Quarantined;
    if !mem.metadata.is_object() {
        mem.metadata = serde_json::json!({});
    }
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert(
            IMPORT_QUARANTINE_REASON_KEY.to_string(),
            serde_json::Value::String(IMPORT_QUARANTINE_REASON_UNVERIFIED.to_string()),
        );
    }
    true
}

/// Caller-supplied dispositions for a v2 integrity import (#2211).
///
/// The v2 route previously ignored `ImportArgs` entirely — always preserving
/// `metadata.agent_id` verbatim and always taking the silent `(title,
/// namespace)` upsert-merge. That silently bypassed the L1
/// restamp-by-default provenance hygiene (one attacker-controlled
/// `spec_version` key flipped the identity posture of the whole import) and
/// could CLOBBER a destination row's content on a title collision. These
/// options replicate the L1 `ImportArgs` semantics on the v2 path.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Preserve `metadata.agent_id` VERBATIM (the operator explicitly
    /// passed `--trust-source`). Default `false` = restamp with the
    /// caller's id, exactly like the L1 import path.
    ///
    /// Verbatim identity is gated EXCLUSIVELY on this explicit operator
    /// flag — deliberately NOT on "the bundle carries a re-verified
    /// signed_events spine": with no enrolled verifier an UNSIGNED chain
    /// is hash-link-consistent by construction and trivially forgeable,
    /// so an intact spine is NOT identity attestation and earns no
    /// implicit trust (fail-closed, #2211).
    pub trust_source: bool,
    /// The caller identity used to restamp `metadata.agent_id` when
    /// [`Self::trust_source`] is `false` (the L1 restamp parity).
    pub caller_agent_id: String,
    /// Disposition on a `(title, namespace)` collision between an imported
    /// memory and an EXISTING destination row with a DIFFERENT id —
    /// replicating the L1 `--on-conflict` semantics: `Version` (default —
    /// auto-suffix the incoming title, never clobber), `Merge` (legacy
    /// silent upsert-merge), `Error` (refuse + skip the colliding row,
    /// counted + warned, the rest of the bundle continues).
    pub on_conflict: ConflictMode,
    /// #10646 (`G-16`) — land any imported memory that lacks a destination-verified
    /// Ed25519 agent attestation (`attest_level != "agent_attested"`) as
    /// [`crate::models::LifecycleState::Quarantined`] with
    /// `metadata.quarantine_reason = "import_unverified"`. Default `false`
    /// preserves backward compatibility.
    pub quarantine_unverified: bool,
}

impl Default for ImportOptions {
    /// The L1-parity secure default: restamp identity, never clobber.
    fn default() -> Self {
        Self {
            trust_source: false,
            caller_agent_id: String::new(),
            on_conflict: ConflictMode::Version,
            quarantine_unverified: false,
        }
    }
}

/// Per-class outcome of an integrity import.
///
/// A returned `ImportReport` always has `committed == true`: the function
/// returns `Err` (and applies zero rows) on any fail-closed rejection, so a
/// report can only exist for a bundle that fully landed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    pub memories: usize,
    pub links: usize,
    pub signed_events: usize,
    pub memory_revisions: usize,
    pub forget_tombstones: usize,
    pub agent_lineage: usize,
    pub model_attestations: usize,
    pub governance_rules: usize,
    /// Governance rules dropped because their operator signature did not
    /// verify against the enrolled operator key (verify-or-drop, L3).
    pub governance_rejected: usize,
    /// #10646 (`G-16`) — memories landed `Quarantined` because
    /// `quarantine_unverified` was enabled and the row lacked verified
    /// `agent_attested` provenance.
    #[serde(default)]
    pub quarantined_unverified: usize,
    /// Trust anchors seen in the envelope (advisory — never adopted).
    pub trust_anchors_seen: usize,
    /// `_agents` rows whose caller-carried flat public-key binding was
    /// removed. Since schema v97, only a persisted possession, open-head
    /// succession, or guardian-recovery witness may append the authoritative
    /// history row; `--trust-source` preserves authorship claims but is
    /// intentionally not key possession.
    pub pubkey_bindings_stripped: usize,
    /// v1.0.0 #2571 — `archived_memories[]` rows staged (raw, byte-preserved).
    pub archived_memories: usize,
    /// v1.0.0 #2571 — archived rows skipped because admitting them would
    /// create illegal dual residency: the id is currently LIVE at the
    /// destination and the archive reason is a GENUINE archival (not
    /// #2570's `in_place_edit` live-snapshot exception, which is admitted).
    pub archived_memories_skipped_dual_residency: usize,
    /// v1.0.0 #2571 — `namespace_meta[]` bindings staged. NEVER clobbers an
    /// existing destination binding (`ON CONFLICT DO NOTHING`) — a
    /// namespace the destination already governs keeps its own policy.
    pub namespace_meta: usize,
    /// v1.0.0 #2571 — `archived_memory_links[]` (schema v70 / #1771) rows
    /// staged (raw, byte-preserved; no endpoint-presence gate — the table
    /// carries no FK by design).
    pub archived_memory_links: usize,
    /// Memory rows skipped because a tombstone forbade re-admission —
    /// counting BOTH the bundle's own tombstones AND the DESTINATION's
    /// pre-existing `forget_tombstones` (#2208: a destination-forgotten
    /// memory must never resurrect through an import).
    pub tombstoned_skipped: usize,
    /// Bundle `forget_tombstones` NOT staged because their id is currently
    /// LIVE at the destination (#2208 re-audit N2: an unauthenticated bundle
    /// tombstone must not suppress a live destination row — it would plant a
    /// contradictory live-row+tombstone state and permanently block the id's
    /// future admission; only the destination's own forget funnel erases).
    pub tombstones_skipped_live: usize,
    /// Memory rows skipped because the DESTINATION holds the id in
    /// `archived_memories` under a GENUINE archival reason (#2208 adjacent:
    /// re-admitting it live would leave the id in BOTH tables; the sanctioned
    /// way back to live is `memory_archive_restore`). v1.0.0 #2570 — an
    /// `archive_reason='in_place_edit'` snapshot of a STILL-LIVE row is NOT a
    /// genuine archival and is NOT counted here; it is admitted (then
    /// idempotent-skipped as a same-id re-import).
    pub archived_skipped: usize,
    /// Memory rows skipped because the id is ALREADY LIVE at the destination —
    /// an idempotent same-id re-import (the corpus's own export re-applied
    /// onto an existing corpus). NOT a failure and NOT counted in `memories`
    /// (no write happened): the durable row is kept, never overwritten
    /// (#2569, 5-agent vote 4d3ea1c5). A divergent incoming copy adds a
    /// `warnings` entry but is still not applied.
    pub idempotent_skipped: usize,
    /// Memory rows whose `metadata.agent_id` was restamped with the
    /// caller's id (the L1-parity default; `--trust-source` disables).
    /// Counts BOTH the live `memories[]` lane and — since #3150 — the
    /// `archived_memories[]` lane (an archived row's author claim is the
    /// ownership predicate `restore_archived_for_caller` gates on).
    pub restamped: usize,
    /// Memory rows skipped under `--on-conflict error` because their
    /// `(title, namespace)` collided with an existing destination row.
    pub conflicts_skipped: usize,
    /// Memory rows skipped because they failed the L1-parity input
    /// validation ([`crate::validate::validate_memory`]) — size / range /
    /// RFC3339 (incl. the #1834 `valid_from`/`valid_until`) (pre-ship 3x7
    /// HIGH-2; the `cli::io` L1 import has run this per-row gate since #1780
    /// — the v2 route ran ZERO validation). NOT the credential screen: the
    /// redact-before-attestation step upstream has already MASKED any
    /// credential material under every non-`off` screen mode, so
    /// `validate_memory`'s caller-origin screen never fires on this funnel
    /// (see the redact call site). Counts BOTH the live `memories[]` lane and
    /// — since #3150 — the `archived_memories[]` lane; the `warnings` entry
    /// names which.
    pub invalid_skipped: usize,
    /// Link rows skipped because they failed
    /// [`crate::validate::validate_link`] (id shape / relation / self-link).
    pub invalid_links_skipped: usize,
    /// Link rows skipped because an endpoint memory is ABSENT at insert
    /// time (skipped earlier in this import — tombstoned / archived /
    /// invalid / forged / conflict-refused — or never present at the
    /// destination). `memory_links` carries `REFERENCES memories(id)`
    /// FKs and `db::open` sets `PRAGMA foreign_keys=ON`; SQLite's
    /// `OR IGNORE` conflict resolution does NOT apply to FK constraints,
    /// so without this probe one dangling edge would FK-error and roll
    /// back the WHOLE all-or-nothing transaction (pre-ship 3x7 F1).
    pub links_skipped_missing_endpoint: usize,
    /// Memory rows whose wire-asserted attestation was NOT honoured: the
    /// bundle claimed `attest_level=agent_attested` (or presented a
    /// signature) but the DESTINATION could not verify it (re-attributed
    /// under restamp, no destination-enrolled author key, or no signature),
    /// so the row landed `attest_level=claimed` (pre-ship 3x7 HIGH-1 — the
    /// wire `attest_level` is NEVER trusted). Counts BOTH the live
    /// `memories[]` lane and — since #3150 — the `archived_memories[]` lane.
    pub attestation_downgraded: usize,
    /// Memory rows SKIPPED because they presented a `write_signature` that
    /// FAILED verification against the destination-enrolled author key — a
    /// presented-but-invalid signature is always rejected, never downgraded
    /// to `claimed` (the #1464 invariant; mirrors the federation receive
    /// path's per-row skip disposition). Counts BOTH the live `memories[]`
    /// lane and — since #3150 — the `archived_memories[]` lane.
    pub forged_signature_skipped: usize,
    /// v1.0.0 #3151 — `archived_memories[]` snapshots NOT staged because the
    /// destination already holds a DIFFERENT archived snapshot under that id
    /// (durable title/content, or `archived_at` / `archive_reason`, differ).
    /// The destination's row is KEPT and the bundle's is not applied — the
    /// same disposition the LIVE `memories[]` lane takes on a divergent id
    /// ([`Self::idempotent_skipped`] + a warning): the substrate never
    /// silently overwrites a durable row, and since #3151 it never silently
    /// swallows the incoming one either.
    pub archived_memories_skipped_divergent: usize,
    /// v1.0.0 #3151 — `archived_memory_links[]` edges NOT staged because a
    /// DIFFERENT archived edge already occupies that
    /// `(source_id, target_id, relation)` at the destination. Same
    /// keep-destination + WARN + count disposition as
    /// [`Self::archived_memories_skipped_divergent`].
    pub archived_memory_links_skipped_divergent: usize,
    /// #10388 — link rows (live `links[]` AND `archived_memory_links[]`)
    /// that landed `unsigned` below the level their bundle claimed, because
    /// the destination could not prove the claim (no signature, no enrolled
    /// key for `observed_by`, or a level an imported link cannot hold). Their
    /// signature and `observed_by` bytes are kept (3-agent vote (71472661)
    /// L-5); each one is named in `warnings`.
    pub links_attest_lowered: usize,
    /// #10388 — link rows (live AND archived) SKIPPED because their signature
    /// FAILED against the destination-enrolled key for `observed_by`. A forged
    /// signature is never stored at a lower level (the #1464 invariant); each
    /// one is named in `warnings`.
    pub links_attest_forged_skipped: usize,
    /// #10414 — link rows (live AND archived) stored at the level this
    /// destination proved, which differs from the level the bundle claimed
    /// (3-agent vote (71472661) V-5); each one is named in `warnings`.
    pub links_attest_relabeled: usize,
    /// #10414 — live link rows NOT applied because a DIFFERENT row already
    /// holds the natural key at the destination; the destination row is
    /// kept unchanged (V-1, V-3) and each one is named in `warnings`.
    /// Archived link rows in that case are counted in
    /// [`Self::archived_memory_links_skipped_divergent`].
    pub links_conflict_kept: usize,
    /// v1.0.0 #3151 — `namespace_meta[]` bindings NOT staged because the
    /// destination already governs that namespace with a DIFFERENT binding.
    /// The `ON CONFLICT DO NOTHING` policy itself is DELIBERATE (an import
    /// must never silently override policy the destination operator
    /// established), but pre-fix the drop was UNACCOUNTED — no counter, no
    /// warning, no signal at all.
    pub namespace_meta_skipped_divergent: usize,
    /// v1.0.0 #3149/#3151 — bundle rows on a RAW `INSERT OR IGNORE` /
    /// `ON CONFLICT DO NOTHING` lane whose insert was suppressed because a
    /// BYTE-IDENTICAL row is already at the destination: a genuine idempotent
    /// re-import, not a staged write. Counted HERE rather than in the
    /// per-class `staged` counters, which now count ONLY rows that actually
    /// landed — the report must never assert a row it did not write (the
    /// struct's own "a report can only exist for a bundle that fully landed"
    /// contract). A DIVERGENT surviving row is never counted here: on the
    /// SIGNED write-once lanes (#3149 — `forget_tombstones`,
    /// `model_attestations`) it REFUSES the bundle, and on the #2571 lanes
    /// (#3151) it is counted + warned via the matching
    /// `*_skipped_divergent` field.
    pub idempotent_rows_already_present: usize,
    /// `true` when the imported audit spine re-verified in the transaction.
    pub reverify_chain_ok: bool,
    /// `true` when the staged `memory_revisions` chain replayed cleanly
    /// (contiguous unique sequences, linked `prev_hash`es — #2209).
    pub reverify_revisions_ok: bool,
    /// `true` iff the transaction committed (always `true` on the `Ok` path).
    pub committed: bool,
    /// Human-readable non-fatal notes (dropped governance rules).
    pub warnings: Vec<String>,
    /// #10411 F1 (3-agent vote (71472661) A-2) — the exact number of atoms
    /// restored with `atom_of` NULL because their parent was absent from the
    /// bundle and the destination (or quarantined or tombstoned there).
    pub atom_parents_absent: usize,
    /// #10411 F1 — those atoms named with their absent parent, capped at
    /// [`crate::portability::atom_columns::ATOM_PARENTS_ABSENT_WARNINGS_MAX`]
    /// plus one final "more" entry.
    pub atom_parents_absent_warnings: Vec<String>,
}

/// #2211 / #3150 — the L1-parity restamp-by-default provenance hygiene,
/// shared by the live `memories[]` lane and the `archived_memories[]` lane.
///
/// Verbatim identity is preserved ONLY under the operator's explicit
/// `--trust-source` (see [`ImportOptions::trust_source`]). Otherwise the
/// caller's id replaces `metadata.agent_id` and the ORIGINAL claim is
/// preserved under `imported_from_agent_id`, exactly like the L1 `cli::io`
/// path.
///
/// Returns the row's ORIGINAL `metadata.agent_id` claim, which
/// [`super::attestation::apply_import_attestation`] needs for the federation re-attribution rule
/// (`apply_inbound_write_attestation`).
///
/// **Why the archived lane needs it too (#3150):** an archived row's
/// `metadata.agent_id` is the OWNERSHIP predicate
/// `storage::restore_archived_for_caller` gates on, so a bundle-chosen author
/// on an archived snapshot decides who may promote that row back to LIVE —
/// and the restored live row then carries the bundle's author claim verbatim.
/// Leaving the archived lane unstamped would have left the live lane's
/// provenance hygiene bypassable by routing the row through
/// `archived_memories[]` instead of `memories[]`.
pub(super) fn restamp_inbound_identity(
    staged: &mut crate::models::Memory,
    opts: &ImportOptions,
    report: &mut ImportReport,
) -> Option<String> {
    let original_claim = staged
        .metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string);
    if !opts.trust_source
        && let Some(obj) = staged.metadata.as_object_mut()
    {
        obj.insert(
            crate::META_KEY_AGENT_ID.to_string(),
            serde_json::Value::String(opts.caller_agent_id.clone()),
        );
        if let Some(orig) = original_claim.as_ref()
            && orig.as_str() != opts.caller_agent_id
        {
            obj.insert(
                crate::models::field_names::IMPORTED_FROM_AGENT_ID.to_string(),
                serde_json::Value::String(orig.clone()),
            );
            report.restamped += 1;
        }
        // #8443 (arXiv 2610.38209) - never keep a claimed content_principal.
        crate::role_grounding::restamp_untrusted_import(
            obj,
            original_claim.as_deref(),
            &opts.caller_agent_id,
        );
    }
    // #3625 — TAIL GUARANTEE (mirrors the v1 importer + receive): after the
    // `!trust_source` restamp above, ensure EVERY posture leaves a valid #3124
    // owner stamp — trust-source-with-no-agent_id (Applied). A present author is
    // Kept; non-object metadata is left UNTOUCHED (NotAnObject) so the
    // metadata-shape validation still refuses it (#2264).
    crate::identity::owner_stamp::ensure_stamped(&mut staged.metadata, &opts.caller_agent_id);
    original_claim
}

/// Pre-ship 3x7 F1 — lightweight existence probe for a link endpoint
/// against the STAGED transaction state. Deliberately NOT
/// [`crate::storage::get`] (full row read + decrypt path) — one
/// `EXISTS` per endpoint is all the FK gate needs.
///
/// # Errors
///
/// Surfaces underlying query failures.
pub(super) fn memory_row_exists(conn: &Connection, id: &str) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM memories WHERE id = ?1)",
        params![id],
        |r| r.get(0),
    )
    .with_context(|| format!("import: endpoint-presence probe for memory {id}"))
}
