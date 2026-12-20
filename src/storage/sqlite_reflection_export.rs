// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite reflection-export snapshot loader and sealed re-check boundary
//! (extracted from `mcp::tools::export_reflection` for layering parity under
//! Epic #10749).

use anyhow::Context as _;
use serde_json::Value;

use crate::db;
#[cfg(feature = "sal")]
use crate::models::MemoryKind;

/// Plain L3 row shape for outbound `reflects_on` edges read from SQLite.
#[derive(Debug, Clone)]
pub(crate) struct OutboundReflectsOnRow {
    pub target_id: String,
    pub attest_level: String,
    pub created_at: String,
}

/// Same SQL projection the CLI uses, locally re-issued at L3 so both MCP and
/// `SqliteStore` share one query without introducing a `store -> mcp` edge.
pub(crate) fn collect_outbound_reflects_on_rows(
    conn: &rusqlite::Connection,
    memory_id: &str,
) -> Result<Vec<OutboundReflectsOnRow>, anyhow::Error> {
    let mut stmt = conn.prepare(
        "SELECT target_id, COALESCE(attest_level, 'unsigned'), created_at \
         FROM memory_links \
         WHERE source_id = ?1 AND relation = 'reflects_on' \
         ORDER BY created_at ASC",
    )?;
    let rows = stmt.query_map(rusqlite::params![memory_id], |row| {
        Ok(OutboundReflectsOnRow {
            target_id: row.get(0)?,
            attest_level: row.get(1)?,
            created_at: row.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Load a reflection and its outbound `reflects_on` edges inside ONE SQLite
/// read snapshot, proving the reflection and every source through
/// [`sealed_recheck::read_and_recheck_unsealed_member`] (#10142).
#[cfg(feature = "sal")]
pub(crate) fn load_reflection_bundle_sqlite(
    conn: &rusqlite::Connection,
    memory_id: &str,
    caller: Option<&str>,
) -> anyhow::Result<(crate::models::Memory, Vec<OutboundReflectsOnRow>)> {
    let (reflection, edges) =
        crate::governance::policy_version::with_read_snapshot(conn, |snap_conn| {
            let reflection = sealed_recheck::read_and_recheck_unsealed_member(
                snap_conn,
                memory_id,
                memory_id,
                caller,
                read_reflection_member,
            )?;
            if !matches!(reflection.as_memory().memory_kind, MemoryKind::Reflection) {
                return Err(crate::errors::refusal(format!(
                    "memory is not a reflection: {memory_id}"
                )));
            }
            let edges = collect_outbound_reflects_on_rows(snap_conn, memory_id)
                .context("reading reflects_on links")?;
            for edge in &edges {
                let _verified_source = sealed_recheck::read_and_recheck_unsealed_member(
                    snap_conn,
                    &edge.target_id,
                    memory_id,
                    caller,
                    read_reflection_member,
                )?;
            }
            Ok((reflection, edges))
        })?;
    Ok((reflection.into_memory(), edges))
}

/// Admit a reflection or source without disclosing which member was hidden/missing.
///
/// Private to `sqlite_reflection_export`: every production caller outside this
/// module MUST enter through [`sealed_recheck::read_and_recheck_unsealed_default`]
/// or [`sealed_recheck::read_and_recheck_unsealed_member`] so sealed rows can
/// never be decrypted or materialized (#10178, #10182, CBC-03).
///
/// # Errors
///
/// Returns `ReflectionNotFound` if the row is absent or unreadable by `caller`,
/// or a storage error if reading the substrate fails.
fn read_reflection_member(
    conn: &rusqlite::Connection,
    member_id: &str,
    reflection_id: &str,
    caller: Option<&str>,
) -> anyhow::Result<crate::models::Memory> {
    db::get(conn, member_id)
        .context("reading reflection substrate")?
        .filter(|memory| crate::visibility::is_readable_on_query(memory, caller, None))
        .ok_or_else(|| anyhow::Error::new(crate::errors::ReflectionNotFound::new(reflection_id)))
}

/// Test-only wrapper for [`read_reflection_member`] (#10181, #10178, #10182).
/// Never compiled into production builds (`#[cfg(any(test, feature = "test-support"))]`).
///
/// # Errors
///
/// Same errors as [`read_reflection_member`].
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn read_reflection_member_for_test(
    conn: &rusqlite::Connection,
    member_id: &str,
    reflection_id: &str,
    caller: Option<&str>,
) -> anyhow::Result<crate::models::Memory> {
    read_reflection_member(conn, member_id, reflection_id, caller)
}

/// Exact refusal prefix when the reader returns a row whose `id` differs from
/// the requested `member_id` (#10181, #10234).
pub(crate) const ROW_IDENTITY_MISMATCH_PREFIX: &str = "reflection export row identity mismatch";

/// Format the exact row-identity mismatch refusal (#10181, #10234).
#[must_use]
pub(crate) fn row_identity_mismatch_msg(requested: &str, got: &str) -> String {
    format!("{ROW_IDENTITY_MISMATCH_PREFIX}: requested {requested}, got {got}")
}

/// Exact refusal prefix when pre-check, read, and post-check disagree on
/// [`RowVersion`] (#10180, #10235).
pub(crate) const ROW_VERSION_MISMATCH_PREFIX: &str = "reflection export row version mismatch";

/// Format the exact row-version mismatch refusal (#10180, #10235).
#[must_use]
pub fn row_version_mismatch_msg(member_id: &str) -> String {
    format!("{ROW_VERSION_MISMATCH_PREFIX} for {member_id}: row changed across read window")
}

/// Unsealed row-version fingerprint compared across pre-check, read, and
/// post-check (#10180, #10236, #10178, #10182) over `(id, namespace,
/// lifecycle_state, owner, metadata_blake3, updated_at, version,
/// content_blake3)`. Rows sealed before the pre-check (or still sealed at
/// post-check) are classified as [`RowClassification::Sealed`] (or refused as
/// absent/hidden) and rejected; mid-read and pre-commit mutations (including
/// in-place scope narrowing or namespace/lifecycle changes without bumping
/// `updated_at`/`version`) are caught by full fingerprint equality.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RowVersion {
    id: String,
    namespace: String,
    lifecycle_state: crate::models::LifecycleState,
    owner: Option<String>,
    metadata_blake3: [u8; 32],
    updated_at: String,
    version: i64,
    content_blake3: [u8; 32],
}

impl RowVersion {
    fn from_unsealed_memory(memory: &crate::models::Memory) -> Self {
        Self {
            id: memory.id.clone(),
            namespace: memory.namespace.clone(),
            lifecycle_state: memory.lifecycle_state,
            owner: extract_owner(&memory.metadata),
            metadata_blake3: hash_canonical_metadata(&memory.metadata),
            updated_at: memory.updated_at.clone(),
            version: memory.version,
            content_blake3: *blake3::hash(memory.content.as_bytes()).as_bytes(),
        }
    }
}

fn hash_canonical_metadata(metadata: &Value) -> [u8; 32] {
    let bytes = serde_json::to_vec(metadata).unwrap_or_default();
    *blake3::hash(&bytes).as_bytes()
}

fn extract_owner(metadata: &Value) -> Option<String> {
    metadata
        .get("agent_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Visibility-checked sealed classification + row-version fingerprint (#10082, #10180).
#[derive(Debug, Clone, PartialEq, Eq)]
enum RowClassification {
    Absent,
    Unsealed(RowVersion),
    Sealed,
}

/// Build the canonical typed `SEALED_EXPORT_REFUSED` error for one memory row
/// without any panicking branch (r1 item 4).
fn sealed_export_refusal(id: &str) -> anyhow::Error {
    anyhow::Error::new(crate::export_sealed::SealedExportRefused {
        table: crate::export_sealed::tables::MEMORIES,
        count: 1,
        first_id: id.to_owned(),
    })
}

/// Private visibility boundary: [`RecheckedRow`] holds a private `Memory` and
/// its verified [`RowVersion`], and can ONLY be constructed by
/// [`read_and_recheck_unsealed_member`], making it unrepresentable for a caller
/// to export or promote a row that skipped either the pre-read classification,
/// the fresh post-read re-check, or the identity and row-version binding
/// (#10082, #10178, #10180, #10181, #10182, CBC-03/05).
pub(crate) mod sealed_recheck {
    use super::{
        RowClassification, RowVersion, classify_visible_sealed_state, read_reflection_member,
        sealed_export_refusal,
    };

    /// A memory row proven to have passed pre-read visibility+sealed
    /// classification, a fresh post-read sealed re-check, `memory.id == member_id`
    /// identity binding, and identical `RowVersion` across all three steps
    /// (#10082, #10180, #10181).
    #[must_use]
    pub(crate) struct RecheckedRow {
        memory: crate::models::Memory,
        version: RowVersion,
    }

    impl RecheckedRow {
        #[must_use]
        pub(crate) fn as_memory(&self) -> &crate::models::Memory {
            &self.memory
        }

        #[cfg(feature = "sal")]
        #[must_use]
        pub(super) fn into_memory(self) -> crate::models::Memory {
            self.memory
        }

        /// Re-verify inside a caller-held write transaction (`BEGIN IMMEDIATE`)
        /// that this row is STILL visible, unsealed, and at the exact same
        /// [`RowVersion`] proven during the read snapshot (#10178, #10182).
        ///
        /// # Errors
        ///
        /// Returns `SealedExportRefused` if the row was sealed, `ReflectionNotFound`
        /// if it vanished or became hidden, or `row_version_mismatch_msg` if its
        /// unsealed state changed between the read snapshot and the write lock.
        pub(crate) fn verify_unchanged_unsealed(
            &self,
            conn: &rusqlite::Connection,
            reflection_id: &str,
            caller: Option<&str>,
        ) -> anyhow::Result<()> {
            let current = match classify_visible_sealed_state(
                conn,
                &self.memory.id,
                reflection_id,
                caller,
            )? {
                RowClassification::Sealed => return Err(sealed_export_refusal(&self.memory.id)),
                RowClassification::Absent => {
                    return Err(anyhow::Error::new(crate::errors::ReflectionNotFound::new(
                        reflection_id,
                    )));
                }
                RowClassification::Unsealed(version) => version,
            };
            if current != self.version {
                return Err(crate::errors::refusal(super::row_version_mismatch_msg(
                    &self.memory.id,
                )));
            }
            Ok(())
        }
    }

    /// Re-verify a member id that was newly linked after the read snapshot:
    /// refuses immediately with `SealedExportRefused` if sealed,
    /// `ReflectionNotFound` if hidden/absent, or `row_version_mismatch_msg`
    /// otherwise (#10178, #10182).
    pub(crate) fn classify_member_for_recheck(
        conn: &rusqlite::Connection,
        member_id: &str,
        reflection_id: &str,
        caller: Option<&str>,
    ) -> anyhow::Result<()> {
        match classify_visible_sealed_state(conn, member_id, reflection_id, caller)? {
            RowClassification::Sealed => Err(sealed_export_refusal(member_id)),
            RowClassification::Absent => Err(anyhow::Error::new(
                crate::errors::ReflectionNotFound::new(reflection_id),
            )),
            RowClassification::Unsealed(_) => Ok(()),
        }
    }

    /// Standard production entry point for sibling modules (`export_reflection`,
    /// `skill_promote`): runs [`read_and_recheck_unsealed_member`] with the private
    /// substrate reader so callers never touch raw `db::get` (#10178, #10182).
    pub(crate) fn read_and_recheck_unsealed_default(
        conn: &rusqlite::Connection,
        member_id: &str,
        reflection_id: &str,
        caller: Option<&str>,
    ) -> anyhow::Result<RecheckedRow> {
        read_and_recheck_unsealed_member(
            conn,
            member_id,
            reflection_id,
            caller,
            read_reflection_member,
        )
    }

    /// Execute pre-read sealed classification, invoke the caller-supplied
    /// `read_member`, run a fresh post-read sealed re-check, and verify
    /// `memory.id == member_id` plus identical [`RowVersion`] across all three
    /// steps inside the caller's read snapshot (#10082, #10180, #10181).
    pub(crate) fn read_and_recheck_unsealed_member<F>(
        conn: &rusqlite::Connection,
        member_id: &str,
        reflection_id: &str,
        caller: Option<&str>,
        read_member: F,
    ) -> anyhow::Result<RecheckedRow>
    where
        F: FnOnce(
            &rusqlite::Connection,
            &str,
            &str,
            Option<&str>,
        ) -> anyhow::Result<crate::models::Memory>,
    {
        let pre_version =
            match classify_visible_sealed_state(conn, member_id, reflection_id, caller)? {
                RowClassification::Sealed => return Err(sealed_export_refusal(member_id)),
                RowClassification::Absent => {
                    return Err(anyhow::Error::new(crate::errors::ReflectionNotFound::new(
                        reflection_id,
                    )));
                }
                RowClassification::Unsealed(version) => version,
            };
        let read_result = read_member(conn, member_id, reflection_id, caller);
        // Fresh post-read re-check (never reusing `pre_version`): runs even
        // when `read_member` returned `Err` so a row sealed or hidden at any
        // point before `read_member` returns still answers the exact
        // visibility-gated `SEALED_EXPORT_REFUSED` or `ReflectionNotFound`.
        let post_version =
            match classify_visible_sealed_state(conn, member_id, reflection_id, caller)? {
                RowClassification::Sealed => return Err(sealed_export_refusal(member_id)),
                RowClassification::Absent => {
                    return Err(anyhow::Error::new(crate::errors::ReflectionNotFound::new(
                        reflection_id,
                    )));
                }
                RowClassification::Unsealed(version) => version,
            };
        let memory = read_result?;
        // #10181 (F2): confirm the returned row is the requested member_id.
        if memory.id != member_id {
            return Err(crate::errors::refusal(super::row_identity_mismatch_msg(
                member_id, &memory.id,
            )));
        }
        // #10180 (F1) / #10236: bind pre-check, read row, and post-check to ONE
        // exact unsealed row version (id, owner, updated_at, version,
        // content_blake3); rows sealed at pre-check or post-check are classified
        // `RowClassification::Sealed` and refused before this comparison.
        let read_version = RowVersion::from_unsealed_memory(&memory);
        if post_version != pre_version || read_version != pre_version {
            return Err(crate::errors::refusal(super::row_version_mismatch_msg(
                member_id,
            )));
        }
        Ok(RecheckedRow {
            memory,
            version: pre_version,
        })
    }
}

/// #10061 / #10064 / #10082 / #10180 / #10178 — classify one member row (`id`:
/// the reflection itself or a source it reflects on) without decrypting it. An
/// absent row returns `Ok(RowClassification::Absent)`. For BOTH sealed and
/// unsealed rows, the visibility + lifecycle gate runs UNCONDITIONALLY before
/// branching on `encrypted_envelope`: hidden from `caller`, not recall-visible,
/// or with metadata that does not parse (fail closed), it returns
/// `Err(ReflectionNotFound(reflection_id))` so a sealed hidden member is
/// indistinguishable from a hidden plain or absent one and an unsealed hide
/// cannot slip past `verify_unchanged_unsealed` or `classify_member_for_recheck`.
/// Visible sealed rows return `Ok(RowClassification::Sealed)` before any
/// decrypt; visible unsealed rows return `Ok(RowClassification::Unsealed(RowVersion))`.
fn classify_visible_sealed_state(
    conn: &rusqlite::Connection,
    id: &str,
    reflection_id: &str,
    caller: Option<&str>,
) -> anyhow::Result<RowClassification> {
    use rusqlite::OptionalExtension as _;
    let header = conn
        .query_row(
            "SELECT id, namespace, metadata, lifecycle_state, updated_at, version, \
                    content, encrypted_envelope \
             FROM memories WHERE id = ?1",
            rusqlite::params![id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<i64>>(5)?.unwrap_or(1),
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<Vec<u8>>>(7)?,
                ))
            },
        )
        .optional()
        .context("classifying reflection row")?;
    let Some((row_id, namespace, metadata_raw, lifecycle, updated_at, version, content, envelope)) =
        header
    else {
        return Ok(RowClassification::Absent);
    };
    let not_found = || anyhow::Error::new(crate::errors::ReflectionNotFound::new(reflection_id));
    let Ok(metadata) = serde_json::from_str::<Value>(&metadata_raw) else {
        return Err(not_found());
    };
    let lifecycle_state = crate::models::LifecycleState::from_str(&lifecycle).unwrap_or_default();
    let probe = crate::models::Memory {
        id: row_id,
        namespace,
        metadata,
        lifecycle_state,
        ..Default::default()
    };
    if !probe.lifecycle_state.is_recall_visible()
        || !crate::visibility::is_readable_on_query(&probe, caller, None)
    {
        return Err(not_found());
    }
    if envelope.is_some() {
        return Ok(RowClassification::Sealed);
    }
    let owner = extract_owner(&probe.metadata);
    let metadata_blake3 = hash_canonical_metadata(&probe.metadata);
    Ok(RowClassification::Unsealed(RowVersion {
        id: probe.id,
        namespace: probe.namespace,
        lifecycle_state: probe.lifecycle_state,
        owner,
        metadata_blake3,
        updated_at,
        version,
        content_blake3: *blake3::hash(content.as_bytes()).as_bytes(),
    }))
}
