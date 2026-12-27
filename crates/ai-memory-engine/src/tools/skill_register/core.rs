// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Registration core, schema validation, and version-chain helpers for
//! `memory_skill_register`.

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension as _, params};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::identity::keypair::AgentKeypair;
use crate::identity::object_owner::{
    MutationPrincipal, authorize_owner_mutation, funnel as object_funnel,
    stored_owner_metadata as skill_owner_metadata,
};
use crate::models::field_names;
use crate::signed_events::{SignedEvent, append_signed_event_no_tx, payload_hash};
use crate::skill_integrity::{compute_skill_digest, resource_digest};

// ---------------------------------------------------------------------------
// v0.9.0 §11.5 B7-SKILL (#1865) — parameters_schema fail-closed validation
// ---------------------------------------------------------------------------

/// Structurally validate an optional `parameters_schema` value at the
/// REGISTER boundary — FAIL CLOSED (#1865). Skill rows are admin-minted
/// executable artefacts (#949): a malformed schema must be rejected when
/// the skill is minted, never deferred to activation (`memory_skill_get`).
///
/// No external jsonschema-validator crate is a dependency of this crate,
/// so validation is structural rather than full JSON-Schema-draft
/// conformance: the top-level value must be a JSON object; when present,
/// `type` must be the string `"object"`; `properties` (when present) must
/// be an object whose every value is itself a JSON object; `required`
/// (when present) must be an array of strings, each naming a key that
/// actually exists in `properties`.
///
/// # Errors
///
/// Returns an [`anyhow::Error`] describing the first structural violation
/// encountered. The callers (`handle_skill_register` /
/// `handle_skill_promote_from_reflection`) `.map_err(|e| format!(...))`
/// it into their `String`-error surface with a fail-closed prefix; the
/// helper itself uses `anyhow` per the QUAL-7 "new validation helpers
/// should return `Result<(), MemoryError>` or anyhow" discipline.
pub(crate) fn validate_parameters_schema(schema: &Value) -> anyhow::Result<()> {
    let obj = schema
        .as_object()
        .ok_or_else(|| crate::errors::invalid_input("parameters_schema must be a JSON object"))?;

    if let Some(ty) = obj.get("type")
        && ty.as_str() != Some("object")
    {
        return Err(crate::errors::invalid_input(format!(
            "parameters_schema.type must be \"object\" when present: got {ty}"
        )));
    }

    let properties = match obj.get(field_names::PROPERTIES) {
        Some(props) => Some(props.as_object().ok_or_else(|| {
            crate::errors::invalid_input("parameters_schema.properties must be a JSON object")
        })?),
        None => None,
    };
    if let Some(props_obj) = properties {
        for (key, val) in props_obj {
            if !val.is_object() {
                return Err(crate::errors::invalid_input(format!(
                    "parameters_schema.properties.{key} must be a JSON object schema"
                )));
            }
        }
    }

    if let Some(required) = obj.get("required") {
        let req_arr = required.as_array().ok_or_else(|| {
            crate::errors::invalid_input(
                "parameters_schema.required must be a JSON array of strings",
            )
        })?;
        for r in req_arr {
            let name = r.as_str().ok_or_else(|| {
                crate::errors::invalid_input("parameters_schema.required entries must be strings")
            })?;
            let known = properties.is_some_and(|p| p.contains_key(name));
            if !known {
                return Err(crate::errors::invalid_input(format!(
                    "parameters_schema.required references unknown property '{name}'"
                )));
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// v0.9.0 §11.5 B7-SKILL (#1865) — version-chain surfacing
// ---------------------------------------------------------------------------

/// Walk the `superseded_by` chain BACKWARD from `skill_id`, counting how
/// many rows precede it (inclusive of itself), to derive its 1-indexed
/// position in the (namespace, name) version chain.
///
/// The chain already exists at register time (each re-register sets the
/// prior current row's `superseded_by` to the new row's id) — this is a
/// pure read-side derivation, no new column. Works for the current
/// (non-superseded) row and for any old, already-superseded row: the walk
/// only asks "who did I supersede?", which is independent of whether
/// something newer exists ahead of `skill_id`.
///
/// A lookup failure on any hop is treated identically to "no predecessor"
/// (`.ok()`) — the worst case is undercounting a chain on a transient SQL
/// hiccup, never a hard failure of the caller's read/write path.
/// `#10830` (`STD2-P2-2`) — hard hop ceiling for [`compute_skill_version`] so
/// corrupted or cyclic `superseded_by` rows can never loop unboundedly while
/// holding SQLite's write transaction lock. Fails closed on cycle detection or
/// hop-cap exhaustion instead of returning a partial count.
pub(crate) const MAX_SKILL_VERSION_HOPS: usize = 10_000;

pub(crate) fn compute_skill_version(conn: &Connection, skill_id: &str) -> Result<i64, String> {
    let mut version: i64 = 1;
    let mut current = skill_id.to_string();
    let mut visited = std::collections::HashSet::new();
    visited.insert(current.clone());
    loop {
        let prev: Option<String> = conn
            .query_row(
                "SELECT id FROM skills WHERE superseded_by = ?1",
                params![current],
                |row| row.get(0),
            )
            .ok();
        match prev {
            Some(p) => {
                if !visited.insert(p.clone()) {
                    return Err(format!(
                        "skills superseded_by cycle detected at {p} while computing version for {skill_id}"
                    ));
                }
                if visited.len() > MAX_SKILL_VERSION_HOPS {
                    return Err(format!(
                        "skills superseded_by chain for {skill_id} exceeded {MAX_SKILL_VERSION_HOPS} hops"
                    ));
                }
                version += 1;
                current = p;
            }
            None => return Ok(version),
        }
    }
}

// ---------------------------------------------------------------------------
// zstd helpers
// ---------------------------------------------------------------------------

pub(super) fn compress(data: &[u8]) -> Result<Vec<u8>, String> {
    zstd::encode_all(data, 3).map_err(|e| format!("zstd compress error: {e}"))
}

// ---------------------------------------------------------------------------
// Internal registration core
// ---------------------------------------------------------------------------

/// Outcome of a successful skill registration.
pub(crate) struct RegisterResult {
    pub id: String,
    pub digest: Vec<u8>,
    pub superseded: Option<String>,
    /// v0.9.0 §11.5 B7-SKILL (#1865) — 1-indexed position of `id` in its
    /// (namespace, name) version chain (see [`compute_skill_version`]).
    pub version: i64,
}

/// Why [`register_core`] refused. A type, so the #8832 shadow refusal keeps
/// its class and wire code on every surface (ERRORS-09) instead of being
/// flattened to text; every other failure keeps its historic text.
#[derive(Debug)]
pub(crate) enum RegisterCoreError {
    /// A typed register-metadata refusal (the #8832 shadow guard).
    Refused(crate::skill_integrity::RegisterMetadataRefusal),
    /// A typed pre-insert refusal evaluated inside the `BEGIN IMMEDIATE`
    /// write lock before any row is written (#10178, #10182).
    PreInsert(anyhow::Error),
    /// Every other failure, as caller-facing text.
    Text(String),
}

impl From<String> for RegisterCoreError {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

/// Whether a register may supersede a current row bound to another
/// principal (#8832, B-12). The register path guards; promote does not (its
/// binding is substrate-derived from the reflection's own visibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupersedeGuard {
    /// A caller-supplied binding may supersede only its own bound lineage.
    BoundToSamePrincipal,
    /// The historic rule: any current row is superseded.
    Unguarded,
}

/// Core registration logic shared by the folder and inline paths.
///
/// `canonical_fm_json` is the sorted JSON encoding of the frontmatter
/// fields that go into the digest surface.
#[allow(clippy::too_many_arguments)]
pub(crate) fn register_core(
    conn: &Connection,
    namespace: &str,
    name: &str,
    description: &str,
    license: Option<&str>,
    compatibility: Option<&str>,
    allowed_tools: &[String],
    metadata: &Value,
    body_bytes: &[u8],
    resource_digests: Vec<Vec<u8>>,
    resources: &[(String, String, Vec<u8>)], // (path, kind, content)
    active_keypair: Option<&AgentKeypair>,
    principal: &MutationPrincipal,
    supersede_guard: SupersedeGuard,
) -> Result<RegisterResult, RegisterCoreError> {
    register_core_with_precommit(
        conn,
        namespace,
        name,
        description,
        license,
        compatibility,
        allowed_tools,
        metadata,
        body_bytes,
        resource_digests,
        resources,
        active_keypair,
        principal,
        supersede_guard,
        |_| Ok(()),
    )
}

/// Variant of [`register_core`] that runs `pre_insert_check` INSIDE the
/// `BEGIN IMMEDIATE` transaction (after acquiring SQLite's exclusive write
/// lock and BEFORE inserting any row into `skills` or `skill_resources`).
/// If `pre_insert_check` returns `Err(e)`, the transaction rolls back cleanly
/// and the typed `anyhow::Error` is preserved via [`RegisterCoreError::PreInsert`]
/// (#10178, #10182).
#[allow(clippy::too_many_arguments)]
pub(crate) fn register_core_with_precommit<F>(
    conn: &Connection,
    namespace: &str,
    name: &str,
    description: &str,
    license: Option<&str>,
    compatibility: Option<&str>,
    allowed_tools: &[String],
    metadata: &Value,
    body_bytes: &[u8],
    resource_digests: Vec<Vec<u8>>,
    resources: &[(String, String, Vec<u8>)], // (path, kind, content)
    active_keypair: Option<&AgentKeypair>,
    principal: &MutationPrincipal,
    supersede_guard: SupersedeGuard,
    pre_insert_check: F,
) -> Result<RegisterResult, RegisterCoreError>
where
    F: FnOnce(&Connection) -> anyhow::Result<()>,
{
    // Build canonical frontmatter JSON for digest computation. #8832 — the
    // single canonical encoder the verified read path recomputes with, so a
    // `_visibility` scope binding in `metadata` is sealed into the digest.
    let canonical_fm = crate::skill_integrity::canonical_frontmatter(
        namespace,
        name,
        description,
        license,
        compatibility,
        allowed_tools,
        metadata,
    )?;

    let digest = compute_skill_digest(&canonical_fm, body_bytes, resource_digests);

    // Sign if keypair available.
    let (signature_bytes, signing_agent_str): (Option<Vec<u8>>, Option<String>) =
        if let Some(kp) = active_keypair {
            use ed25519_dalek::Signer as _;
            let sig = kp.private.as_ref().map(|sk| {
                let signing_key = ed25519_dalek::SigningKey::from_bytes(sk.as_bytes());
                signing_key.sign(&digest).to_bytes().to_vec()
            });
            // #8834 (security M1 b) — the signer is stored only beside a
            // signature it produced: a keypair without a private key leaves
            // the row unsigned and unattributed, never a named signer with no
            // signature (which the verified read path refuses).
            let agent = sig.as_ref().map(|_| kp.agent_id.clone());
            (sig, agent)
        } else {
            (None, None)
        };

    // #10830 (`S3-P1-1`) — enforce `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` /
    // `asi-hard` on `skill_register`: refuse unsigned skill registration when
    // no stdio session signer is installed (an installed session signer seals
    // own-agent rows and refuses foreign-owner rows via `#10012`).
    if signature_bytes.is_none()
        && crate::identity::attest::global_strict_attestation_enabled()
        && crate::identity::session_signer::session_signer().is_none()
    {
        return Err(RegisterCoreError::Text(
            crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE.to_string(),
        ));
    }

    let allowed_tools_json =
        serde_json::to_string(allowed_tools).map_err(|e| format!("allowed_tools JSON: {e}"))?;
    let metadata_json =
        serde_json::to_string(metadata).map_err(|e| format!("metadata JSON: {e}"))?;

    let body_blob = compress(body_bytes)?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let new_id = Uuid::new_v4().to_string();

    // #1887 — the SELECT-current-row → INSERT skills → INSERT skill_resources →
    // UPDATE prev.superseded_by sequence together maintains the single-non-
    // superseded-row invariant, so it MUST run as ONE atomic transaction
    // (project SSOT: BEGIN IMMEDIATE, as capture_turn / store::synthesis use).
    // On a bare autocommit connection, a partial failure could leave a skills
    // row whose signed digest covers resource_digests never fully persisted,
    // or leave the prior version un-superseded (TWO rows satisfying
    // `superseded_by IS NULL`); and the read-modify-write SELECT→INSERT→UPDATE
    // was a TOCTOU under concurrent same-(namespace,name) registrations (also
    // reachable via HTTP /api/v1/skill/register). BEGIN IMMEDIATE takes the
    // write lock up front, serialising concurrent registrations; RAII drop of
    // `tx` rolls back ALL writes on any early `?` return below.
    let tx =
        rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| crate::error_text::mcp_foreign_err("skill register BEGIN IMMEDIATE", e))?;
    let conn: &Connection = &tx;

    // #10178 / #10182 — caller-supplied invariant check under the exclusive
    // write lock BEFORE any `skills`/`skill_resources` row is written.
    pre_insert_check(conn).map_err(RegisterCoreError::PreInsert)?;

    // Find the current (non-superseded) row for this (namespace, name),
    // carrying its `retired_at` so we can enforce the #2024 retire REFUSE,
    // its `metadata` (the owner stamp) for the #8772 owner gate, and its
    // stored metadata for the #8832 shadow guard. A store fault propagates
    // (fail closed, per ERRORS-19) instead of reading as "no current row".
    let prev: Option<(String, Option<i64>, String)> = conn
        .query_row(
            "SELECT id, retired_at, metadata FROM skills \
             WHERE namespace = ?1 AND name = ?2 AND superseded_by IS NULL",
            params![namespace, name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|e| crate::error_text::mcp_foreign_err("skill register current row", e))?;

    // #8772 — superseding an existing lineage head is a mutation of that
    // head: only its recorded owner may do it. Checked INSIDE the BEGIN
    // IMMEDIATE tx (the owner stamp cannot change between check and write)
    // and BEFORE the retired REFUSE, so a non-owner learns nothing about the
    // lineage's retire state.
    if let Some((prev_id, _, prev_metadata)) = &prev {
        authorize_owner_mutation(
            principal,
            &skill_owner_metadata(prev_metadata),
            prev_id,
            object_funnel::SKILL_SUPERSEDE,
        )
        .map_err(|e| RegisterCoreError::Text(e.to_string()))?;
    }

    // #2024 — REFUSE re-registration onto a RETIRED lineage. This runs
    // INSIDE the BEGIN IMMEDIATE tx (which took the write lock up front),
    // so a concurrent retire/register cannot race a silent revive: any
    // retire mutation serialises against us, and the RAII drop of `tx`
    // rolls back on this early return. Unretire the lineage before
    // re-registering.
    if matches!(prev, Some((_, Some(_), _))) {
        return Err(RegisterCoreError::Text(format!(
            "skill lineage '{namespace}/{name}' is retired; unretire before re-registering"
        )));
    }
    // #8832 (B-12) — a bound register never supersedes (shadows) a current
    // row that is not bound to the same principal. Inside the IMMEDIATE tx,
    // so the row checked is the row superseded.
    if supersede_guard == SupersedeGuard::BoundToSamePrincipal
        && let Some((_, _, prev_metadata)) = &prev
        && !crate::skill_integrity::bound_register_may_supersede(metadata, prev_metadata)
    {
        return Err(RegisterCoreError::Refused(
            crate::skill_integrity::RegisterMetadataRefusal::ShadowsExisting,
        ));
    }
    let prev_id: Option<String> = prev.map(|(id, _, _)| id);

    // Insert new row.
    conn.execute(
        "INSERT INTO skills \
            (id, namespace, name, description, license, compatibility, \
             allowed_tools, metadata, body_blob, digest, signature, \
             signing_agent, created_at) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![
            new_id,
            namespace,
            name,
            description,
            license,
            compatibility,
            allowed_tools_json,
            metadata_json,
            body_blob,
            digest,
            signature_bytes,
            signing_agent_str,
            now_secs,
        ],
    )
    .map_err(|e| crate::error_text::mcp_foreign_err("skills INSERT", e))?;

    // Insert resources.
    for (res_path, res_kind, res_content) in resources {
        let res_digest = resource_digest(res_content);
        let res_blob = compress(res_content)?;
        conn.execute(
            "INSERT INTO skill_resources \
                (skill_id, resource_path, resource_kind, content_blob, digest) \
             VALUES (?1,?2,?3,?4,?5)",
            params![new_id, res_path, res_kind, res_blob, res_digest],
        )
        .map_err(|e| crate::error_text::mcp_foreign_err("skill_resources INSERT", e))?;
    }

    // Update previous row's superseded_by.
    let superseded = if let Some(ref prev) = prev_id {
        conn.execute(
            "UPDATE skills SET superseded_by = ?1 WHERE id = ?2",
            params![new_id, prev],
        )
        .map_err(|e| crate::error_text::mcp_foreign_err("superseded_by UPDATE", e))?;
        Some(prev.clone())
    } else {
        None
    };

    // Append signed_events audit row.
    let event_payload = json!({
        "skill_id": new_id,
        "namespace": namespace,
        "name": name,
        "action": if superseded.is_some() { "supersede" } else { "register" },
    });
    let event_bytes = serde_json::to_vec(&event_payload).unwrap_or_default();
    let ev_hash = payload_hash(&event_bytes);
    let attest = if signature_bytes.is_some() {
        crate::models::AttestLevel::SelfSigned.as_str()
    } else {
        crate::models::AttestLevel::Unsigned.as_str()
    };
    let event = SignedEvent {
        id: Uuid::new_v4().to_string(),
        agent_id: signing_agent_str
            .clone()
            .unwrap_or_else(|| "anonymous".to_string()),
        event_type: crate::signed_events::event_types::SKILL_REGISTERED.to_string(),
        payload_hash: ev_hash,
        signature: signature_bytes.clone(),
        attest_level: attest.to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..SignedEvent::default()
    };
    // #1887 + #10830 (`S3-P1-2`) — append `skill.registered` inside the SAME
    // `BEGIN IMMEDIATE` transaction and FAIL CLOSED on error (rolling back the
    // skill registration) instead of silently swallowing audit-append failures.
    let anchor = append_signed_event_no_tx(conn, &event)
        .map_err(|e| crate::error_text::mcp_foreign_err("skill register audit append", e))?;

    // v0.9.0 §11.5 B7-SKILL (#1865) + #10830 (`STD2-P2-2`) — fail closed if
    // the superseded_by chain is cyclic or exceeds MAX_SKILL_VERSION_HOPS.
    let version = compute_skill_version(conn, &new_id)?;

    // Commit the atomic register (skills + resources + supersede) as one unit.
    tx.commit()
        .map_err(|e| crate::error_text::mcp_foreign_err("skill register COMMIT", e))?;
    anchor.emit_after_commit();

    Ok(RegisterResult {
        id: new_id,
        digest,
        superseded,
        version,
    })
}
