// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #7111 — the sqlite consolidate funnel's DESTINATION slot: the upsert
//! statement for the summary row and the title-slot admission that runs before
//! it. Split out of `storage/mod.rs` (QUAL-10 ceiling) with no behaviour of its
//! own beyond postgres parity: an occupied live `(title, namespace)` slot is
//! merged into in place, a hidden holder refuses typed and unnamed.

use anyhow::Result;
use rusqlite::Connection;

use super::{ConflictError, InsertConflictArm, title_slot_holder};

/// #7111 — the consolidation summary's upsert statement: the raw `INSERT`
/// `consolidate_with_expected_versions` always ran, plus the postgres-parity
/// `ON CONFLICT` arm so an occupied destination `(title, namespace)` merges in
/// place instead of failing with a UNIQUE violation. Both backends now do the
/// same on the surviving row: content, envelope, tags, priority, confidence,
/// kind, source, access count and `updated_at` move to the summary; `version`
/// is bumped by one; the tier only moves up the ladder and a long-tier result
/// clears `expires_at` (otherwise the later expiry wins); the genesis `cid`
/// pair, the lifecycle state and the existing row's provenance metadata keys
/// survive. The postgres upsert gained the version bump and the expiry clear in
/// #7557 (it carried neither, so a promoted row still expired). The arm shares
/// the conflict target and the in-statement merge backstop with every other
/// create funnel, so a hidden holder is never updated.
pub(super) static CONSOLIDATE_UPSERT_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2948 / #7111) — the destination
        // overwrite is recorded by the SUPERSEDE leaf the caller emits.
        format!(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, access_count, created_at, updated_at, expires_at, metadata, confidence_source, cid, cid_genesis, encrypted_envelope, memory_kind, citations, authority_origin, falsifiers, review_due_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?17, ?8, ?9, ?10, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?18, ?19, ?20, ?21, ?22)
         {conflict_target} DO UPDATE SET
            cid = memories.cid,
            cid_genesis = memories.cid_genesis,
            content = excluded.content,
            {embedding_clear},
            encrypted_envelope = excluded.encrypted_envelope,
            tags = excluded.tags,
            priority = excluded.priority,
            confidence = excluded.confidence,
            memory_kind = excluded.memory_kind,
            citations = excluded.citations,
            authority_origin = CASE
                WHEN memories.authority_origin = 'external_untrusted' OR excluded.authority_origin = 'external_untrusted' THEN 'external_untrusted'
                WHEN memories.authority_origin = 'peer_agent' OR excluded.authority_origin = 'peer_agent' THEN 'peer_agent'
                WHEN memories.authority_origin = 'agent_inference' OR excluded.authority_origin = 'agent_inference' THEN 'agent_inference'
                WHEN memories.authority_origin = 'verified_evidence' OR excluded.authority_origin = 'verified_evidence' THEN 'verified_evidence'
                ELSE excluded.authority_origin END,
            falsifiers = excluded.falsifiers,
            review_due_at = excluded.review_due_at,
            source = excluded.source,
            access_count = excluded.access_count,
            tier = CASE WHEN excluded.tier = 'long' THEN 'long'
                        WHEN memories.tier = 'long' THEN 'long'
                        WHEN excluded.tier = 'mid' THEN 'mid'
                        ELSE memories.tier END,
            expires_at = CASE WHEN excluded.tier = 'long' OR memories.tier = 'long' THEN NULL
                              ELSE MAX(COALESCE(excluded.expires_at, memories.expires_at),
                                       COALESCE(memories.expires_at, excluded.expires_at)) END,
            updated_at = excluded.updated_at,
            version = memories.version + 1,
            metadata = json_patch(
                CASE WHEN {unstamped_owner}
                    THEN json_remove(json_patch(
                        excluded.metadata,
                        COALESCE(
                            (SELECT json_group_object(key, CASE WHEN type IN ('array', 'object') THEN json(value) ELSE value END)
                             FROM json_each(memories.metadata)
                             WHERE key IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')),
                            '{{}}'
                        )
                    ), '$.agent_id')
                    ELSE json_patch(
                        excluded.metadata,
                        COALESCE(
                            (SELECT json_group_object(key, CASE WHEN type IN ('array', 'object') THEN json(value) ELSE value END)
                             FROM json_each(memories.metadata)
                             WHERE key IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')),
                            '{{}}'
                        )
                    ) END,
                COALESCE(
                    (SELECT json_group_object(key, CASE WHEN type IN ('array', 'object') THEN json(value) ELSE value END)
                     FROM json_each(excluded.metadata)
                     WHERE key IN ('derived_from', 'consolidated_from_agents')),
                    '{{}}'
                )
            )
         {merge_backstop}
         RETURNING id",
        conflict_target = crate::models::TITLE_SLOT_CONFLICT_TARGET,
        embedding_clear = super::insert_sql::UPSERT_EMBEDDING_CLEAR,
        merge_backstop = crate::models::title_slot_merge_backstop("memories"),
        unstamped_owner = crate::identity::owner_stamp::sqlite_unstamped_predicate(
            crate::identity::owner_stamp::UPSERT_SURVIVING_METADATA_COL,
        ),
    )
    },
);

/// #10830 (`STD1-P1-2`) — live destination holder discovered during
/// [`admit_destination`], so the consolidate funnel can archive its pre-image
/// before overwrite and union its `derived_from` / `consolidated_from_agents`
/// and `citations` with the incoming consolidation sources.
pub(super) struct DestSlotPreimage {
    pub(super) id: String,
    pub(super) append_only_version: Option<i64>,
}

/// Title-slot admission for the consolidation summary, the sqlite twin of
/// postgres `pg_title_slot_admission(.., Merge, ..)` (#3690 / #3695): a hidden
/// holder of the summary's title refuses the consolidation typed and UNNAMED
/// (empty id) BEFORE any source is touched. A tenant consolidate admits against
/// the consolidator's own scope; a substrate one has no viewer. Returns the
/// colliding live destination pre-image (if any), carrying its `id` and
/// append-only `version`, else `None`.
///
/// # Errors
///
/// A typed [`ConflictError`] for a refused holder; otherwise the holder probe's
/// database error.
pub(super) fn admit_destination(
    conn: &Connection,
    title: &str,
    namespace: &str,
    new_id: &str,
    viewer: Option<&str>,
) -> Result<Option<DestSlotPreimage>> {
    let slot_holder = title_slot_holder(conn, title, namespace, viewer)?;
    let facts = crate::visibility::TitleSlotFacts {
        holder: slot_holder.as_ref().map(|h| (h.id.clone(), h.admission)),
        same_id_hidden: None,
    };
    if let crate::visibility::TitleSlotDisposition::Refuse { named } =
        crate::visibility::title_slot_disposition(InsertConflictArm::Merge, new_id, &facts)
    {
        return Err(ConflictError {
            existing_id: named.unwrap_or_default(),
            title: title.to_string(),
            namespace: namespace.to_string(),
        }
        .into());
    }
    Ok(slot_holder.map(|h| DestSlotPreimage {
        id: h.id,
        append_only_version: crate::config::append_only_enabled().then_some(h.version),
    }))
}
