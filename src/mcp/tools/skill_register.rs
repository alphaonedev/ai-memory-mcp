// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_skill_register` handler (L1-5 Agent Skills substrate).
//!
//! Registers a SKILL.md-format skill into the `skills` table. Accepts
//! either:
//! - `folder_path` — a directory containing `SKILL.md` plus optional
//!   resource files, **or**
//! - `inline_skill` — the raw SKILL.md text as a string.
//!
//! Registration is idempotent with respect to digest: re-registering
//! the same content produces the same SHA-256 digest and creates a new
//! row (version chain). The previous current row's `superseded_by` is
//! set to the new row's id.
//!
//! # Ed25519 attestation
//!
//! When an `active_keypair` is provided the digest is signed with the
//! agent's private key and the `signing_agent` column is populated.
//! The matching `signed_events` row is appended for the Bucket 1
//! attestation chain.

use crate::models::field_names;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension as _, params};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::identity::keypair::AgentKeypair;
use crate::identity::object_owner::{
    MutationPrincipal, authorize_owner_mutation, funnel as object_funnel, stamp_owner,
    stored_owner_metadata as skill_owner_metadata,
};
use crate::parsing::skill_md;
use crate::signed_events::{SignedEvent, append_signed_event_no_tx, payload_hash};

// ---------------------------------------------------------------------------
// Digest computation
// ---------------------------------------------------------------------------

/// Compute the canonical SHA-256 digest over the skill's signing surface:
///   `canonical_frontmatter_json_bytes || body_bytes || sorted_resource_digests`
///
/// `resource_digests` is a sorted list of per-resource SHA-256 hashes
/// (empty when no resources are attached).
pub(super) fn compute_skill_digest(
    canonical_fm: &[u8],
    body_bytes: &[u8],
    mut resource_digests: Vec<Vec<u8>>,
) -> Vec<u8> {
    resource_digests.sort();
    let mut hasher = Sha256::new();
    hasher.update(canonical_fm);
    hasher.update(body_bytes);
    for rd in &resource_digests {
        hasher.update(rd);
    }
    hasher.finalize().to_vec()
}

/// Compute a per-resource SHA-256 over decompressed bytes.
pub(super) fn resource_digest(content: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(content);
    hasher.finalize().to_vec()
}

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
pub(super) fn validate_parameters_schema(schema: &Value) -> anyhow::Result<()> {
    let obj = schema
        .as_object()
        .ok_or_else(|| crate::errors::invalid_input("parameters_schema must be a JSON object"))?;

    if let Some(ty) = obj.get("type") {
        if ty.as_str() != Some("object") {
            return Err(crate::errors::invalid_input(format!(
                "parameters_schema.type must be \"object\" when present: got {ty}"
            )));
        }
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
#[must_use]
pub(super) fn compute_skill_version(conn: &Connection, skill_id: &str) -> i64 {
    let mut version: i64 = 1;
    let mut current = skill_id.to_string();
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
                version += 1;
                current = p;
            }
            None => break,
        }
    }
    version
}

// ---------------------------------------------------------------------------
// zstd helpers
// ---------------------------------------------------------------------------

fn compress(data: &[u8]) -> Result<Vec<u8>, String> {
    zstd::encode_all(data, 3).map_err(|e| format!("zstd compress error: {e}"))
}

// ---------------------------------------------------------------------------
// Internal registration core
// ---------------------------------------------------------------------------

/// Outcome of a successful skill registration.
pub(super) struct RegisterResult {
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
pub(super) enum RegisterCoreError {
    /// A typed register-metadata refusal (the #8832 shadow guard).
    Refused(super::skill_integrity::RegisterMetadataRefusal),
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
pub(super) enum SupersedeGuard {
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
pub(super) fn register_core(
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
pub(super) fn register_core_with_precommit<F>(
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
    let canonical_fm = super::skill_integrity::canonical_frontmatter(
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
                let signing_key = ed25519_dalek::SigningKey::from_bytes(
                    sk.as_bytes()
                        .try_into()
                        .expect("ed25519 signing key is always 32 bytes"),
                );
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
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| {
        crate::mcp::error_text::mcp_foreign_err("skill register BEGIN IMMEDIATE", e)
    })?;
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
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill register current row", e))?;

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
        && !super::skill_integrity::bound_register_may_supersede(metadata, prev_metadata)
    {
        return Err(RegisterCoreError::Refused(
            super::skill_integrity::RegisterMetadataRefusal::ShadowsExisting,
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
    .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skills INSERT", e))?;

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
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill_resources INSERT", e))?;
    }

    // Update previous row's superseded_by.
    let superseded = if let Some(ref prev) = prev_id {
        conn.execute(
            "UPDATE skills SET superseded_by = ?1 WHERE id = ?2",
            params![new_id, prev],
        )
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("superseded_by UPDATE", e))?;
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
    // #1887 — we are already inside a BEGIN IMMEDIATE tx, so use the
    // `_no_tx` variant: the public `append_signed_event` opens its OWN
    // IMMEDIATE tx, which SQLite rejects as a nested transaction. Still
    // best-effort — an audit-append error does not fail (or roll back) the
    // registration; the audit row is simply skipped. #7241 - an appended
    // row's audit anchor is emitted only after the COMMIT below.
    let anchor = append_signed_event_no_tx(conn, &event).unwrap_or_else(|e| {
        tracing::warn!("skill register: audit append skipped (best-effort): {e:#}");
        crate::governance::audit::PendingAuditAnchor::none()
    });

    // v0.9.0 §11.5 B7-SKILL (#1865) — surface the version-chain position.
    let version = compute_skill_version(conn, &new_id);

    // Commit the atomic register (skills + resources + supersede) as one unit.
    tx.commit()
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("skill register COMMIT", e))?;
    anchor.emit_after_commit();

    Ok(RegisterResult {
        id: new_id,
        digest,
        superseded,
        version,
    })
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// MCP and CLI entry. `mutation_principal` is the resolved caller for the
/// #8772 owner gate (`MutationPrincipal::from_process_env` for MCP/CLI;
/// `MutationPrincipal::Granted` for the admin-gated HTTP route). The
/// #8832 `_visibility` scope binding is held to the process's authenticated
/// identity (`AI_MEMORY_AGENT_ID`, else the durable host default).
///
/// # Errors
/// The caller-facing refusal text.
pub fn handle_skill_register(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    mutation_principal: &MutationPrincipal,
) -> Result<Value, String> {
    let principal = crate::identity::resolve_governance_subject(None, None, "register skills")
        .map_err(|e| e.to_string())?;
    handle_skill_register_as(conn, params, active_keypair, &principal, mutation_principal)
        .map_err(register_error_text)
}

/// #8832 — the caller-facing text of a failed register: a typed refusal
/// root keeps its fixed text, a foreign root (storage, filesystem) never
/// reaches the caller: it goes to the operator log and the caller gets the
/// closed class text (#3713, `mcp_foreign_err`).
fn register_error_text(e: anyhow::Error) -> String {
    crate::mcp::error_text::mcp_foreign_err("skill register", e)
}

/// #8832 — the shared register body. `principal` is the authenticated caller
/// context (HTTP: the admin-gated header principal; MCP and CLI: the process
/// identity), never a request field or the skill body; a caller-supplied
/// `_visibility` binding is accepted only when it is exactly the binding
/// promote stamps for it ([`super::skill_integrity::check_register_metadata`]).
///
/// # Errors
/// A [`crate::errors::refusal`] whose `Display` is the caller-facing text.
pub(crate) fn handle_skill_register_as(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    principal: &str,
    mutation_principal: &MutationPrincipal,
) -> anyhow::Result<Value> {
    use crate::errors::refusal;
    // -----------------------------------------------------------------------
    // Input: folder_path or inline_skill
    // -----------------------------------------------------------------------
    let (skill_md_text, resource_files): (String, Vec<(String, String, Vec<u8>)>) =
        if let Some(folder_str) = params["folder_path"].as_str() {
            // #1923 (HIGH, CWE-22/CWE-59) — `folder_path` is fully caller-
            // controlled and this handler is in the unprivileged `Other`
            // capability family, so an unauthenticated MCP client could
            // previously point it at ANY directory the daemon UID can read
            // and, via a planted `resources/loot -> /home/svc/.../key`
            // symlink (followed by `std::fs::read`), exfiltrate arbitrary
            // host secrets. JAIL the read: canonicalize the folder (resolves
            // symlinks + normalises `..`), confine it under an operator-
            // configured import root when set, and refuse to FOLLOW any
            // symlinked entry — reading SKILL.md and resources ONLY from
            // within the canonical root. Fail closed on every ambiguity.
            let import_root_env = std::env::var(SKILLS_IMPORT_ROOT_ENV).ok();
            let root =
                resolve_import_root(folder_str, import_root_env.as_deref()).map_err(refusal)?;

            let md_path = root.join("SKILL.md");
            // SKILL.md must be a regular file inside the root — never a
            // symlink pointing back out of the jail.
            reject_symlink_escape(&md_path, &root).map_err(refusal)?;
            // #3762 — the `io::Error` Display carries the OS path text: log
            // it for the operator, render the failure class to the caller.
            let text = std::fs::read_to_string(&md_path).map_err(|e| {
                tracing::error!(
                    target: crate::mcp::error_text::TRACE_TARGET,
                    requested = folder_str,
                    path = %md_path.display(),
                    error = %e,
                    "cannot read SKILL.md for import"
                );
                let kind = crate::errors::msg::skills_io_kind(e.kind());
                refusal(format!("cannot read SKILL.md in '{folder_str}': {kind}"))
            })?;

            // Collect resource files from a 'resources/' sub-directory.
            let mut res: Vec<(String, String, Vec<u8>)> = Vec::new();
            let res_dir = root.join("resources");
            if res_dir.exists() {
                // `resources` itself must not be a symlink escaping the root.
                reject_symlink_escape(&res_dir, &root).map_err(refusal)?;
                if res_dir.is_dir() {
                    let mut budget = ImportBudget::new();
                    collect_resources(&res_dir, &res_dir, &mut res, &mut budget)
                        .map_err(refusal)?;
                }
            }
            (text, res)
        } else if let Some(inline) = params["inline_skill"].as_str() {
            (inline.to_string(), Vec::new())
        } else {
            return Err(refusal(
                "memory_skill_register requires either 'folder_path' or 'inline_skill'",
            ));
        };

    // -----------------------------------------------------------------------
    // Parse + validate SKILL.md
    // -----------------------------------------------------------------------
    let manifest = skill_md::parse(&skill_md_text).map_err(refusal)?;

    // v0.9.0 §11.5 B7-SKILL (#1865) — accept + VALIDATE `parameters_schema`
    // at REGISTER time. FAIL CLOSED here (before any DB write below): skill
    // rows are admin-minted executable artefacts (#949), so a malformed
    // schema must be rejected at mint time, not deferred to activation
    // (`memory_skill_get`).
    let parameters_schema: Option<&Value> = params
        .get(field_names::PARAMETERS_SCHEMA)
        .filter(|v| !v.is_null());
    if let Some(schema) = parameters_schema {
        validate_parameters_schema(schema).map_err(|e| {
            refusal(format!(
                "parameters_schema rejected at register (fail-closed): {e}"
            ))
        })?;
    }
    // #4065 — `memory_skill_export` now round-trips a registered schema
    // through the SKILL.md frontmatter, so a folder re-register carries it in
    // `manifest.metadata`. A frontmatter-declared schema is held to the SAME
    // fail-closed mint-time validation as the wire argument (it rides the same
    // `skills.metadata` key); the wire argument, when present, still wins.
    if parameters_schema.is_none()
        && let Some(schema) = manifest
            .metadata
            .get(field_names::PARAMETERS_SCHEMA)
            .filter(|v| !v.is_null())
    {
        validate_parameters_schema(schema).map_err(|e| {
            refusal(format!(
                "frontmatter parameters_schema rejected at register (fail-closed): {e}"
            ))
        })?;
    }

    // Mirror `parameters_schema` into the metadata JSON blob (same
    // pattern L2-7's `composes_with_reflections` uses) so it rides the
    // EXISTING `skills.metadata` column — no schema migration. Only
    // inserted when the frontmatter's own metadata parsed to an object
    // (always true for `skill_md::parse` output) and the caller supplied
    // a schema.
    //
    let mut metadata = manifest.metadata.clone();
    if let Some(schema) = parameters_schema {
        if let Value::Object(ref mut map) = metadata {
            map.insert(field_names::PARAMETERS_SCHEMA.to_string(), schema.clone());
        }
    }
    // #8832 (code MEDIUM 2; 3-agent vote (71472661) B 3-0, B-8) — a key in
    // the substrate-reserved `_` namespace is never accepted from the caller,
    // at any depth, except the top-level scope binding in exactly the shape
    // promote stamps for the AUTHENTICATED principal (so an exported promoted
    // skill re-registers with an identical digest for its owner, and a
    // binding naming anyone else is refused). One rule for every input form
    // (folder, inline, MCP, HTTP, CLI), run on the FINAL metadata value that
    // is stored and digested (the wire `parameters_schema` included), which
    // then carries the principal written from the authenticated context.
    super::skill_integrity::bind_register_metadata(&mut metadata, &manifest.namespace, principal)
        .map_err(anyhow::Error::new)?;

    // #913 (security-medium / SOC2, 2026-05-19) — admin/state-change
    // audit. Skill registration mints an executable capability bundle
    // in the substrate; emit the forensic-chain row BEFORE the storage
    // write so the audit trail captures intent regardless of downstream
    // signing / storage outcome.
    //
    // #3363 — BIND the audited actor to the enforced caller, the same rule the
    // sibling skill lifecycle tools (retire / delete / get / promote) now
    // apply: registering an executable capability bundle may not be signed
    // into the forensic chain under a wire-asserted principal.
    let caller = crate::identity::resolve_governance_subject(
        params["agent_id"].as_str(),
        None,
        "register skills",
    )
    .map_err(|e| refusal(e.to_string()))?;
    // #8834 — `signed` reports what register_core does: it signs only with
    // a private key, so a public-only keypair is an unsigned register.
    let signs = active_keypair.is_some_and(|kp| kp.private.is_some());
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        "skill_register",
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident_or_commit("namespace", &manifest.namespace)
            .ident("name", &manifest.name)
            .number("resource_count", resource_files.len())
            .flag("signed", signs),
    );

    // #8772 — record the registering caller as the lineage owner
    // (`metadata.agent_id`, outside the digest surface), the stamp every
    // later supersede / retire / delete is gated on. The resolved caller
    // wins over any inline frontmatter `agent_id` (the #8497 precedent).
    stamp_owner(&mut metadata, &caller);

    let body_bytes = manifest.body.as_bytes();

    // Compute resource digests for the signing surface.
    let res_digests: Vec<Vec<u8>> = resource_files
        .iter()
        .map(|(_, _, content)| resource_digest(content))
        .collect();

    let result = register_core(
        conn,
        &manifest.namespace,
        &manifest.name,
        &manifest.description,
        manifest.license.as_deref(),
        manifest.compatibility.as_deref(),
        &manifest.allowed_tools,
        &metadata,
        body_bytes,
        res_digests,
        &resource_files,
        active_keypair,
        mutation_principal,
        SupersedeGuard::BoundToSamePrincipal,
    )
    .map_err(|e| match e {
        RegisterCoreError::Refused(r) => anyhow::Error::new(r),
        RegisterCoreError::PreInsert(err) => err,
        RegisterCoreError::Text(text) => refusal(text),
    })?;

    let digest_hex = hex::encode(&result.digest);
    let mut response = json!({
        (field_names::REGISTERED): true,
        "id": result.id,
        "namespace": manifest.namespace,
        "name": manifest.name,
        "digest": digest_hex,
        "signed": signs,
        // v0.9.0 §11.5 B7-SKILL (#1865) — surface the version-chain
        // position; the chain itself already existed (supersede-on-
        // register), this just exposes it on the wire.
        "version": result.version,
    });
    if let Some(prev) = result.superseded {
        response[field_names::SUPERSEDED_ID] = json!(prev);
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// #1923 — folder_path import jail
// ---------------------------------------------------------------------------

/// Env naming the operator-configured skills-import jail root. When set, a
/// `folder_path` register MUST canonically resolve to a path INSIDE this
/// root or the read is refused (fail-closed). Unset → the canonical folder
/// is its own root (self-jail), which preserves the legitimate "register
/// any local skill folder" workflow while the symlink-escape guard still
/// prevents reads outside the imported tree.
pub const SKILLS_IMPORT_ROOT_ENV: &str = "AI_MEMORY_SKILLS_IMPORT_ROOT";

/// #1923 — hard ceilings on a single `folder_path` import so a hostile tree
/// cannot exhaust memory / inodes even from inside the jail.
const MAX_IMPORT_FILES: usize = 4_096;
const MAX_IMPORT_BYTES: u64 = 64 * 1024 * 1024;

/// #1923 — running file/byte tally for one import, enforcing the ceilings.
struct ImportBudget {
    files: usize,
    bytes: u64,
}

impl ImportBudget {
    fn new() -> Self {
        Self { files: 0, bytes: 0 }
    }

    fn charge(&mut self, n: u64) -> Result<(), String> {
        self.files += 1;
        if self.files > MAX_IMPORT_FILES {
            return Err(format!(
                "skill import exceeds the max resource file count ({MAX_IMPORT_FILES})"
            ));
        }
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > MAX_IMPORT_BYTES {
            return Err(format!(
                "skill import exceeds the max resource byte budget ({MAX_IMPORT_BYTES})"
            ));
        }
        Ok(())
    }
}

/// #1923 — canonicalize `folder_str` and confine it under `configured_root`
/// when the operator set one. Returns the canonical jail root. Fails closed
/// when the folder cannot be resolved, is not a directory, or escapes the
/// configured root. Split from the env read so it is deterministically
/// unit-testable without mutating process env.
fn resolve_import_root(folder_str: &str, configured_root: Option<&str>) -> Result<PathBuf, String> {
    // `canonicalize` resolves every symlink component AND normalises `..`,
    // so a traversal / symlinked `folder_path` collapses to its true target
    // before any containment check below.
    // #3762 — bind the raw io::Result first, so `?` below propagates only the mapped error.
    let raw_folder = std::fs::canonicalize(Path::new(folder_str));
    let canonical = raw_folder
        .map_err(|_| format!("folder_path '{folder_str}' is not a directory or does not exist"))?;
    if !canonical.is_dir() {
        return Err(format!(
            "folder_path '{folder_str}' is not a directory or does not exist"
        ));
    }
    if let Some(root_str) = configured_root {
        // #3713 — the configured root is OPERATOR config; its path goes to the
        // operator log, never to the caller's error text.
        // #3762 amend — `let .. else`, not `.map_err(..)?`: the derived Gate 7
        // walks a `?` on a canonicalize receiver as a path render whatever the
        // closure renders (#3773); this shape has no `?` on the source and
        // reads identically to a human — the path goes to the operator log,
        // the caller gets the env name.
        let Ok(root) = std::fs::canonicalize(Path::new(root_str)) else {
            tracing::error!(
                target: crate::mcp::error_text::TRACE_TARGET,
                root = root_str,
                "{SKILLS_IMPORT_ROOT_ENV} is not a directory or does not exist"
            );
            return Err(format!(
                "{SKILLS_IMPORT_ROOT_ENV} is not a directory or does not exist"
            ));
        };
        if !canonical.starts_with(&root) {
            // #3762 — the resolved jail ROOT is operator detail: it goes to
            // the operator log, the caller gets the jail label from the ONE
            // renderer both surfaces share.
            tracing::error!(
                target: crate::mcp::error_text::TRACE_TARGET,
                requested = folder_str,
                root = %root.display(),
                "folder_path resolves outside the skills-import root (path-escape refused)"
            );
            return Err(format!(
                "folder_path '{folder_str}' resolves outside the {} (path-escape refused)",
                crate::errors::msg::skills_root_label(crate::errors::msg::SkillsJail::Import)
            ));
        }
    }
    Ok(canonical)
}

/// #1923 — refuse a symlinked path outright (do NOT follow it) and assert
/// its fully-resolved location stays under `root`. `symlink_metadata` does
/// not follow the final component, so a planted symlink is detected here
/// instead of being silently dereferenced by a later `std::fs::read`. A
/// non-existent path is treated as "nothing to guard" so the caller's own
/// read surfaces the real (e.g. missing-SKILL.md) error.
fn reject_symlink_escape(path: &Path, root: &Path) -> Result<(), String> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        // #3713 — the resolved path carries the operator's import root; the
        // caller learns the verdict, the operator log names the entry.
        tracing::warn!(
            target: crate::mcp::error_text::TRACE_TARGET,
            path = %path.display(),
            "refusing symlinked skill path: symlinks are not followed (path-escape defence)"
        );
        return Err(
            "refusing symlinked skill path: symlinks are not followed (path-escape defence)"
                .to_owned(),
        );
    }
    // #3762 — bind the raw io::Result first, so `?` below propagates only the mapped error.
    let raw_path = std::fs::canonicalize(path);
    let resolved = raw_path
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("cannot resolve skill path", e))?;
    if !resolved.starts_with(root) {
        tracing::warn!(
            target: crate::mcp::error_text::TRACE_TARGET,
            path = %path.display(),
            "refusing skill path: resolved path escapes the import root"
        );
        return Err("refusing skill path: resolved path escapes the import root".to_owned());
    }
    Ok(())
}

/// #3762 amend — the caller-facing name of a resource entry: its path RELATIVE
/// to the resources folder, forward-slash joined (the same form the success
/// path stores as `resource_path`), never the canonicalized absolute
/// spelling. Falls back to the entry's file name when the entry is not under
/// `base` (cannot happen for a `read_dir` child, kept total).
fn relative_resource_path(base: &Path, path: &Path) -> String {
    path.strip_prefix(base).map_or_else(
        |_| {
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        },
        |rel| {
            rel.components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        },
    )
}

// ---------------------------------------------------------------------------
// Recursive resource directory walker
// ---------------------------------------------------------------------------

fn collect_resources(
    base: &Path,
    dir: &Path,
    out: &mut Vec<(String, String, Vec<u8>)>,
    budget: &mut ImportBudget,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("read_dir", e))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| crate::mcp::error_text::mcp_foreign_err("dir entry error", e))?;
        let path = entry.path();
        // #1923 — inspect the entry WITHOUT following it. A symlink (to a
        // dir OR a file) is refused so a planted
        // `resources/loot -> /etc/shadow` cannot be read; walking only
        // real directories keeps the traversal inside `base`.
        let md = std::fs::symlink_metadata(&path)
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err("stat resource", e))?;
        if md.file_type().is_symlink() {
            // #3762 amend — `path` is the entry under the canonicalized
            // folder (its RESOLVED spelling): operator log only; the caller
            // gets the entry's name relative to its own folder plus the jail
            // label from the ONE renderer.
            tracing::warn!(
                target: crate::mcp::error_text::TRACE_TARGET,
                path = %path.display(),
                "refusing symlinked resource: symlinks are not followed (path-escape defence)"
            );
            return Err(format!(
                "refusing symlinked resource '{}' under the {}: symlinks are not followed \
                 (path-escape defence)",
                relative_resource_path(base, &path),
                crate::errors::msg::skills_root_label(crate::errors::msg::SkillsJail::Import)
            ));
        }
        if md.is_dir() {
            collect_resources(base, &path, out, budget)?;
        } else {
            // Always emit forward-slash-joined relative paths regardless of
            // host OS. `to_string_lossy()` on Windows produces backslashes
            // ("scripts\\run.sh") which then fail every downstream
            // `WHERE resource_path = 'scripts/run.sh'` lookup — the wire
            // format (and the `memory_skill_resource` MCP contract) is
            // forward-slash-only. Issue #797 sibling fix.
            let rel = path
                .strip_prefix(base)
                .map_err(|_| "path prefix error".to_string())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            // Defense-in-depth: the fully-resolved regular file MUST remain
            // under the import root (catches any escape the symlink check
            // above could miss on an exotic filesystem).
            // #3762 — bind the raw io::Result first, so `?` below propagates only the mapped error.
            let raw_res = std::fs::canonicalize(&path);
            let resolved = raw_res.map_err(|e| {
                crate::mcp::error_text::mcp_foreign_err("cannot resolve resource", e)
            })?;
            if !resolved.starts_with(base) {
                // #3762 amend — same rule: resolved spelling to the operator
                // log, the folder-relative name + the jail label to the caller.
                tracing::warn!(
                    target: crate::mcp::error_text::TRACE_TARGET,
                    path = %path.display(),
                    resolved = %resolved.display(),
                    "refusing resource: resolved path escapes the import root"
                );
                return Err(format!(
                    "refusing resource '{}': resolves outside the {} (path-escape refused)",
                    relative_resource_path(base, &path),
                    crate::errors::msg::skills_root_label(crate::errors::msg::SkillsJail::Import)
                ));
            }
            let content = std::fs::read(&path)
                .map_err(|e| crate::mcp::error_text::mcp_foreign_err("read resource", e))?;
            budget.charge(content.len() as u64)?;
            // Determine kind from sub-directory name or file extension.
            let kind = infer_kind(&rel);
            out.push((rel, kind, content));
        }
    }
    Ok(())
}

fn infer_kind(rel_path: &str) -> String {
    if rel_path.starts_with("scripts/") || rel_path.ends_with(".sh") || rel_path.ends_with(".py") {
        "script".to_string()
    } else if rel_path.starts_with("reference/") || rel_path.starts_with("references/") {
        "reference".to_string()
    } else {
        "asset".to_string()
    }
}

// ---------------------------------------------------------------------------
// hex helper (inline — avoids adding hex dep)
// ---------------------------------------------------------------------------

mod hex {
    pub(super) fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

// --- D1.5 (#986): per-tool McpTool impl for memory_skill_register ---

use crate::mcp::registry::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_skill_register`.
///
/// v0.7.0 #1327 — canonical parameter names are `folder_path` and
/// `inline_skill`. Earlier draft docs used `skill_folder` informally;
/// the parser at `handle_skill_register` (`src/mcp/tools/skill_register.rs:254`)
/// only accepts `folder_path`. The `tool_examples()` catalog in
/// `src/mcp/tools/capabilities.rs` carries a byte-equal worked example
/// for each form.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SkillRegisterRequest {
    /// Dir containing SKILL.md + optional resources/. Canonical field
    /// name is `folder_path` (NOT `skill_folder`).
    #[serde(default)]
    pub folder_path: Option<String>,

    /// Raw SKILL.md text (frontmatter + body).
    #[serde(default)]
    pub inline_skill: Option<String>,

    /// v0.9.0 §11.5 B7-SKILL (#1865) — optional JSON Schema-shaped
    /// object describing the skill's invocation parameters. Structurally
    /// validated and REJECTED (fail-closed) at register time when
    /// malformed; stored in `skills.metadata.parameters_schema`.
    #[serde(default)]
    pub parameters_schema: Option<serde_json::Value>,

    /// #3171 — operator-as-actor: the id recorded as the ACTOR of this
    /// operation (audit / provenance). Honoured since before v1.0.0 but
    /// undeclared until the tool-contract audit. Under the multi-tenant
    /// posture (`AI_MEMORY_AGENT_ID` set) it is BOUND to the caller.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_skill_register`.
#[allow(dead_code)]
pub struct SkillRegisterTool;

impl McpTool for SkillRegisterTool {
    fn name() -> &'static str {
        crate::mcp::registry::tool_names::MEMORY_SKILL_REGISTER
    }
    fn description() -> &'static str {
        "Register an agentskills.io SKILL.md from a folder or inline text."
    }
    fn docs() -> &'static str {
        "L1-5: Ed25519-attested skill registration with version chaining. Re-register same (name, namespace) supersedes prior row."
    }
    fn input_schema() -> Value {
        crate::mcp::registry::input_schema_for::<SkillRegisterRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Other.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_skill_register`.
    //! Shared helpers live at [`crate::mcp::parity_test_helpers`].
    use super::*;
    use crate::mcp::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn skill_register_parity_986() {
        let derived = derived_props_for::<SkillRegisterRequest>();
        assert_property_set_parity("memory_skill_register", &derived);
        assert_descriptions_match("memory_skill_register", &derived);
    }

    #[test]
    fn skill_register_tool_metadata_986() {
        assert_eq!(SkillRegisterTool::name(), "memory_skill_register");
        assert_eq!(SkillRegisterTool::family(), "other");
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Every `RegisterMetadataRefusal` class (the table the HTTP route maps).
    const REGISTER_REFUSALS_8832: [crate::mcp::RegisterMetadataRefusal; 7] = {
        use crate::mcp::RegisterMetadataRefusal as R;
        [
            R::ReservedKey,
            R::MalformedBinding,
            R::ScopeInvalid,
            R::ForeignBinding,
            R::ScopeNotMember,
            R::UnresolvedPrincipal,
            R::ShadowsExisting,
        ]
    };
    /// Foreign roots a register can raise: a storage path, SQL text and an
    /// io error naming a host path. None may reach the caller.
    const FOREIGN_TEXTS_8832: [&str; 3] = [
        "unable to open database file: /srv/secret/ai-memory.db",
        "near \"SELEC\": syntax error in SELECT id FROM skills WHERE owner = 'x'",
        "No such file or directory (os error 2): /home/operator/.skills/x",
    ];

    /// #8832 (C-2) — a foreign register failure reaches the MCP / CLI caller
    /// as the closed storage class text; its detail stays on the log only,
    /// also when wrapped in context.
    #[test]
    fn register_error_text_closes_foreign_roots_8832() {
        for foreign in FOREIGN_TEXTS_8832 {
            for e in [
                anyhow::anyhow!(foreign.to_owned()),
                anyhow::anyhow!(foreign.to_owned()).context("skill register"),
                anyhow::Error::new(std::io::Error::other(foreign.to_owned())),
            ] {
                let text = register_error_text(e);
                assert_eq!(
                    text,
                    crate::mcp::error_text::DB_ERROR_TEXT,
                    "foreign={foreign}"
                );
                assert!(!text.contains(foreign), "foreign text leaked: {text}");
            }
        }
    }

    /// #8832 (C-2) — every typed refusal root keeps its fixed text byte for
    /// byte (bare and under context), and so does an own-text `refusal`.
    #[test]
    fn register_error_text_keeps_typed_refusal_text_8832() {
        for r in REGISTER_REFUSALS_8832 {
            assert_eq!(
                register_error_text(anyhow::Error::new(r)),
                r.message(),
                "{r:?}"
            );
            assert_eq!(
                register_error_text(anyhow::Error::new(r).context("bind")),
                r.message(),
                "{r:?} under context"
            );
        }
        let own = "skill manifest is missing the namespace field";
        assert_eq!(register_error_text(crate::errors::refusal(own)), own);
    }

    fn open_db() -> (rusqlite::Connection, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("test.db");
        let conn = crate::db::open(&path).expect("db::open");
        (conn, dir)
    }

    fn make_keypair() -> AgentKeypair {
        use ed25519_dalek::{SigningKey, VerifyingKey};
        let mut rng = rand_core::OsRng;
        let sk = SigningKey::generate(&mut rng);
        let vk: VerifyingKey = (&sk).into();
        AgentKeypair {
            agent_id: "test:signer".to_string(),
            public: vk,
            private: Some(sk),
        }
    }

    fn minimal_skill_md(name: &str) -> String {
        format!("---\nnamespace: testns\nname: {name}\ndescription: A demo skill.\n---\n\nBody.\n")
    }

    // ---- digest helpers ---------------------------------------------------

    #[test]
    fn compute_skill_digest_is_deterministic() {
        let fm = b"{\"a\":1}";
        let body = b"hello";
        let d1 = compute_skill_digest(fm, body, vec![]);
        let d2 = compute_skill_digest(fm, body, vec![]);
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 32);
    }

    #[test]
    fn compute_skill_digest_resource_order_independent() {
        // Sorted internally; same digest regardless of input order.
        let fm = b"fm";
        let body = b"body";
        let r_a = vec![1u8; 32];
        let r_b = vec![2u8; 32];
        let d_ab = compute_skill_digest(fm, body, vec![r_a.clone(), r_b.clone()]);
        let d_ba = compute_skill_digest(fm, body, vec![r_b, r_a]);
        assert_eq!(d_ab, d_ba);
    }

    #[test]
    fn resource_digest_known_value() {
        // SHA-256 of empty = e3b0...; sanity-check we wired sha2 right.
        let d = resource_digest(b"");
        assert_eq!(
            hex::encode(&d),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn compress_round_trip() {
        let input = b"hello world".repeat(100);
        let compressed = compress(&input).unwrap();
        let decompressed = zstd::decode_all(compressed.as_slice()).unwrap();
        assert_eq!(decompressed, input);
    }

    // ---- handler input validation ----------------------------------------

    #[test]
    fn rejects_missing_input() {
        let (conn, _dir) = open_db();
        let err = handle_skill_register(
            &conn,
            &json!({}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap_err();
        assert!(err.contains("folder_path") || err.contains("inline_skill"));
    }

    #[test]
    fn rejects_nonexistent_folder_path() {
        let (conn, dir) = open_db();
        let bad = dir.path().join("no-such-folder");
        let err = handle_skill_register(
            &conn,
            &json!({"folder_path": bad.to_str().unwrap()}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap_err();
        assert!(err.contains("is not a directory"));
    }

    #[test]
    fn rejects_folder_without_skill_md() {
        let (conn, dir) = open_db();
        let target = dir.path().join("empty");
        std::fs::create_dir_all(&target).unwrap();
        let err = handle_skill_register(
            &conn,
            &json!({"folder_path": target.to_str().unwrap()}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap_err();
        assert!(err.contains("cannot read SKILL.md"));
    }

    // ---- happy path: inline ----------------------------------------------

    #[test]
    fn registers_inline_skill_minimal() {
        let (conn, _dir) = open_db();
        let inline = minimal_skill_md("inline-skill");
        let v = handle_skill_register(
            &conn,
            &json!({"inline_skill": inline}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        assert_eq!(v["registered"], json!(true));
        assert_eq!(v["namespace"], json!("testns"));
        assert_eq!(v["name"], json!("inline-skill"));
        assert_eq!(v["signed"], json!(false));
        let hex_dig = v["digest"].as_str().unwrap();
        assert_eq!(hex_dig.len(), 64);
        // No superseded_id on first register.
        assert!(v.get("superseded_id").is_none());
    }

    #[test]
    fn supersede_returns_previous_id() {
        let (conn, _dir) = open_db();
        let v1 = handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("chain-me")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        let id1 = v1["id"].as_str().unwrap().to_string();

        // Re-register with the same name + namespace → supersede.
        let v2 = handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("chain-me")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        assert_eq!(v2["superseded_id"], json!(id1));
    }

    #[test]
    fn registers_with_active_keypair_signs() {
        let (conn, _dir) = open_db();
        let kp = make_keypair();
        let v = handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("signed-skill")}),
            Some(&kp),
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        assert_eq!(v["signed"], json!(true));
        // Verify the signature column was populated.
        let sig: Option<Vec<u8>> = conn
            .query_row(
                "SELECT signature FROM skills WHERE id = ?1",
                [v["id"].as_str().unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sig.is_some());
        let sig = sig.unwrap();
        assert_eq!(sig.len(), 64); // Ed25519 signature size.

        // signing_agent column populated.
        let sa: Option<String> = conn
            .query_row(
                "SELECT signing_agent FROM skills WHERE id = ?1",
                [v["id"].as_str().unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sa.as_deref(), Some("test:signer"));
    }

    // ---- folder_path path -------------------------------------------------

    fn write_skill_md(dir: &PathBuf, content: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("SKILL.md"), content).unwrap();
    }

    #[test]
    fn registers_from_folder_with_resources() {
        let (conn, dir) = open_db();
        let folder = dir.path().join("skill-folder");
        write_skill_md(&folder, &minimal_skill_md("folder-skill"));
        // Scripts subdir
        let scripts = folder.join("resources").join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        std::fs::write(scripts.join("run.sh"), b"echo hi\n").unwrap();
        // Reference subdir
        let refer = folder.join("resources").join("reference");
        std::fs::create_dir_all(&refer).unwrap();
        std::fs::write(refer.join("notes.md"), b"# Notes\n").unwrap();
        // Plain asset
        let asset = folder.join("resources").join("asset.png");
        std::fs::write(&asset, b"\x89PNG\r\n").unwrap();

        let v = handle_skill_register(
            &conn,
            &json!({"folder_path": folder.to_str().unwrap()}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        assert_eq!(v["registered"], json!(true));
        // Resources are inserted into skill_resources.
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM skill_resources WHERE skill_id = ?1",
                [v["id"].as_str().unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 3);
    }

    #[test]
    fn registers_folder_with_no_resources_dir() {
        // folder without a resources/ subdir is valid — just no resources.
        let (conn, dir) = open_db();
        let folder = dir.path().join("plain-skill");
        write_skill_md(&folder, &minimal_skill_md("plain"));

        let v = handle_skill_register(
            &conn,
            &json!({"folder_path": folder.to_str().unwrap()}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        assert_eq!(v["registered"], json!(true));
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM skill_resources WHERE skill_id = ?1",
                [v["id"].as_str().unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }

    // ---- #1923: folder_path import jail (adversarial) --------------------

    /// #1923 — a `resources/loot` symlink pointing OUTSIDE the imported
    /// folder (at a host secret) MUST be refused, and its bytes must never
    /// reach `skill_resources`. Fail-before/pass-after: pre-fix
    /// `collect_resources` followed the symlink via `std::fs::read` and
    /// exfiltrated the target into `content_blob`.
    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_resource_escaping_folder() {
        let (conn, dir) = open_db();
        // A "secret" file well outside the skill folder (stands in for an
        // ed25519 signing key / SQLCipher passphrase / another tenant DB).
        let secret = dir.path().join("secret.key");
        std::fs::write(&secret, b"TOP-SECRET-ED25519-PRIVATE-KEY-MATERIAL").unwrap();

        let folder = dir.path().join("evil-skill");
        write_skill_md(&folder, &minimal_skill_md("evil"));
        let res = folder.join("resources");
        std::fs::create_dir_all(&res).unwrap();
        // resources/loot -> the out-of-tree secret.
        std::os::unix::fs::symlink(&secret, res.join("loot")).unwrap();

        let err = handle_skill_register(
            &conn,
            &json!({"folder_path": folder.to_str().unwrap()}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap_err();
        assert!(
            err.contains("symlink") || err.contains("path-escape") || err.contains("escapes"),
            "expected symlink-escape refusal, got: {err}"
        );
        // BLOCKED: no resource row was created, so the secret never leaked.
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM skill_resources", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "no resource row must be created on refusal");
    }

    /// #1923 — the `resources` directory itself being a symlink out of the
    /// imported folder is refused before any child is read.
    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_resources_dir() {
        let (conn, dir) = open_db();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("run.sh"), b"echo pwned\n").unwrap();

        let folder = dir.path().join("evil2");
        write_skill_md(&folder, &minimal_skill_md("evil2"));
        // resources -> ../outside  (a symlinked directory escaping the tree)
        std::os::unix::fs::symlink(&outside, folder.join("resources")).unwrap();

        let err = handle_skill_register(
            &conn,
            &json!({"folder_path": folder.to_str().unwrap()}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap_err();
        assert!(
            err.contains("symlink") || err.contains("escapes") || err.contains("path-escape"),
            "expected refusal, got: {err}"
        );
    }

    /// #1923 — with an operator-configured import root, a folder that
    /// resolves OUTSIDE it (sibling / `..` traversal escape / nonexistent)
    /// is refused while one inside it is accepted. Exercised at the pure
    /// `resolve_import_root` layer for determinism (no process-env churn).
    #[test]
    fn import_root_confines_folder_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("jail");
        std::fs::create_dir_all(&root).unwrap();
        let inside = root.join("ok");
        std::fs::create_dir_all(&inside).unwrap();
        let outside = dir.path().join("elsewhere");
        std::fs::create_dir_all(&outside).unwrap();

        let root_s = root.to_str().unwrap();
        // Inside the jail → accepted.
        assert!(resolve_import_root(inside.to_str().unwrap(), Some(root_s)).is_ok());
        // A sibling directory outside the jail → refused.
        let err = resolve_import_root(outside.to_str().unwrap(), Some(root_s)).unwrap_err();
        // #3762 — the closed vocabulary names the jail label, never the
        // resolved jail path.
        assert!(err.contains("outside the skills-import root"), "got: {err}");
        // `..` traversal that lands outside the jail → refused.
        let escape = format!("{root_s}/ok/../../elsewhere");
        let err2 = resolve_import_root(&escape, Some(root_s)).unwrap_err();
        assert!(
            err2.contains("outside the skills-import root") || err2.contains("is not a directory"),
            "got: {err2}"
        );
        // Nonexistent folder → fail closed.
        let err3 = resolve_import_root("/no/such/folder/xyzzy-1923", Some(root_s)).unwrap_err();
        assert!(err3.contains("is not a directory"), "got: {err3}");
    }

    // ---- skill md parse failure ------------------------------------------

    #[test]
    fn rejects_malformed_inline_skill() {
        let (conn, _dir) = open_db();
        let bad = "no frontmatter here, just body text";
        let err = handle_skill_register(
            &conn,
            &json!({"inline_skill": bad}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap_err();
        // The parser surfaces a non-empty error string.
        assert!(!err.is_empty());
    }

    // ---- infer_kind --------------------------------------------------------

    #[test]
    fn infer_kind_classifies_scripts() {
        assert_eq!(infer_kind("scripts/run.sh"), "script");
        assert_eq!(infer_kind("a/b.sh"), "script");
        assert_eq!(infer_kind("a/b.py"), "script");
    }

    #[test]
    fn infer_kind_classifies_references() {
        assert_eq!(infer_kind("reference/x.md"), "reference");
        assert_eq!(infer_kind("references/y.md"), "reference");
    }

    #[test]
    fn infer_kind_defaults_to_asset() {
        assert_eq!(infer_kind("asset.png"), "asset");
        assert_eq!(infer_kind("img/logo.svg"), "asset");
    }

    // ---- collect_resources directly --------------------------------------

    #[test]
    fn collect_resources_walks_nested_dirs() {
        let dir = tempfile::tempdir().unwrap();
        // #1923 — the walker asserts every resolved regular file stays under
        // `base`, so `base` must be the canonical form (matching the handler,
        // which derives it from the canonicalized import root).
        let base = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(base.join("a")).unwrap();
        std::fs::create_dir_all(base.join("b").join("c")).unwrap();
        std::fs::write(base.join("a").join("f1.txt"), b"f1").unwrap();
        std::fs::write(base.join("b").join("c").join("f2.txt"), b"f2").unwrap();

        let mut out: Vec<(String, String, Vec<u8>)> = Vec::new();
        collect_resources(&base, &base, &mut out, &mut ImportBudget::new()).unwrap();
        assert_eq!(out.len(), 2);
        // Resource paths MUST be forward-slash-joined on every platform —
        // they are the wire-format key used by `memory_skill_resource`
        // (`WHERE resource_path = ?2`). The previous `to_string_lossy`
        // implementation emitted backslashes on Windows ("a\\f1.txt") and
        // every peer lookup missed; the assertion below is the exact-string
        // form so a future regression of the same shape fails the test on
        // Unix even when CI is Linux-only.
        let paths: Vec<&str> = out.iter().map(|(p, _, _)| p.as_str()).collect();
        assert!(
            paths.iter().any(|p| *p == "a/f1.txt"),
            "expected exact path 'a/f1.txt'; got {paths:?}"
        );
        assert!(
            paths.iter().any(|p| *p == "b/c/f2.txt"),
            "expected exact path 'b/c/f2.txt'; got {paths:?}"
        );
        assert!(
            paths.iter().all(|p| !p.contains('\\')),
            "no resource path may contain a backslash (wire format is \
             forward-slash-only); got {paths:?}"
        );
    }

    #[test]
    fn collect_resources_rejects_nonexistent() {
        let mut out: Vec<(String, String, Vec<u8>)> = Vec::new();
        let nonexistent = std::path::PathBuf::from("/does/not/exist/at/all");
        let err = collect_resources(
            &nonexistent,
            &nonexistent,
            &mut out,
            &mut ImportBudget::new(),
        )
        .unwrap_err();
        // #3713 — the io error is OPERATOR-ONLY; the caller sees the class.
        assert_eq!(err, crate::mcp::error_text::FILESYSTEM_ERROR_TEXT);
        assert!(!err.contains("/does/not/exist"), "{err}");
    }

    // ---- hex module --------------------------------------------------------

    #[test]
    fn hex_encode_empty_and_bytes() {
        assert_eq!(hex::encode(&[]), "");
        assert_eq!(hex::encode(&[0x00, 0xff, 0xab]), "00ffab");
    }

    // -----------------------------------------------------------------
    // v0.9.0 §11.5 B7-SKILL (#1865) — parameters_schema fail-closed
    // validation at register.
    // -----------------------------------------------------------------

    #[test]
    fn validate_parameters_schema_accepts_well_formed() {
        let schema = json!({
            "type": "object",
            "properties": {
                "path": {"type": "string"},
            },
            "required": ["path"],
        });
        validate_parameters_schema(&schema).expect("well-formed schema must validate");
    }

    #[test]
    fn validate_parameters_schema_accepts_empty_object() {
        validate_parameters_schema(&json!({})).expect("empty object is valid");
    }

    #[test]
    fn validate_parameters_schema_rejects_non_object_top_level() {
        let err = validate_parameters_schema(&json!("not-an-object"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be a JSON object"), "{err}");
        let err = validate_parameters_schema(&json!(["a", "b"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be a JSON object"), "{err}");
    }

    #[test]
    fn validate_parameters_schema_rejects_non_object_type() {
        let err = validate_parameters_schema(&json!({"type": "array"}))
            .unwrap_err()
            .to_string();
        assert!(err.contains("type must be"), "{err}");
    }

    #[test]
    fn validate_parameters_schema_rejects_non_object_properties() {
        let err = validate_parameters_schema(&json!({"properties": "nope"}))
            .unwrap_err()
            .to_string();
        assert!(err.contains("properties must be a JSON object"), "{err}");
    }

    #[test]
    fn validate_parameters_schema_rejects_non_object_property_entry() {
        let err = validate_parameters_schema(&json!({"properties": {"path": "not-a-schema"}}))
            .unwrap_err()
            .to_string();
        assert!(err.contains("properties.path"), "{err}");
    }

    #[test]
    fn validate_parameters_schema_rejects_non_array_required() {
        let err = validate_parameters_schema(&json!({"required": "path"}))
            .unwrap_err()
            .to_string();
        assert!(err.contains("required must be a JSON array"), "{err}");
    }

    #[test]
    fn validate_parameters_schema_rejects_required_referencing_unknown_property() {
        let schema = json!({
            "properties": {"path": {"type": "string"}},
            "required": ["path", "ghost"],
        });
        let err = validate_parameters_schema(&schema).unwrap_err().to_string();
        assert!(err.contains("unknown property 'ghost'"), "{err}");
    }

    #[test]
    fn handle_skill_register_rejects_malformed_parameters_schema() {
        let (conn, _dir) = open_db();
        let inline = minimal_skill_md("bad-schema-skill");
        let err = handle_skill_register(
            &conn,
            &json!({
                "inline_skill": inline,
                "parameters_schema": "not-an-object",
            }),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap_err();
        assert!(
            err.contains("fail-closed") && err.contains("must be a JSON object"),
            "must fail closed at register: {err}"
        );
        // No row must have been minted — fail-closed means BEFORE the
        // storage write, not a rollback of a partial one.
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM skills", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "malformed parameters_schema must not mint a row");
    }

    #[test]
    fn handle_skill_register_accepts_and_stores_parameters_schema() {
        let (conn, _dir) = open_db();
        let inline = minimal_skill_md("good-schema-skill");
        let schema = json!({
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        });
        let v = handle_skill_register(
            &conn,
            &json!({"inline_skill": inline, "parameters_schema": schema.clone()}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        let id = v["id"].as_str().unwrap();
        let metadata_json: String = conn
            .query_row("SELECT metadata FROM skills WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap();
        let metadata: Value = serde_json::from_str(&metadata_json).unwrap();
        assert_eq!(metadata["parameters_schema"], schema);
    }

    // -----------------------------------------------------------------
    // v0.9.0 §11.5 B7-SKILL (#1865) — version-chain surfacing.
    // -----------------------------------------------------------------

    #[test]
    fn compute_skill_version_is_one_for_fresh_row() {
        let (conn, _dir) = open_db();
        let v = handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("fresh-version")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        assert_eq!(v["version"], json!(1));
    }

    #[test]
    fn compute_skill_version_increments_on_supersede_chain() {
        let (conn, _dir) = open_db();
        let v1 = handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("chain-version")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        assert_eq!(v1["version"], json!(1));
        let v2 = handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("chain-version")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        assert_eq!(v2["version"], json!(2));
        let v3 = handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("chain-version")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        assert_eq!(v3["version"], json!(3));

        // An OLD (already-superseded) row's own version is its position
        // in the chain at the time it was current, not the chain's
        // current length.
        let id1 = v1["id"].as_str().unwrap();
        assert_eq!(compute_skill_version(&conn, id1), 1);
        let id2 = v2["id"].as_str().unwrap();
        assert_eq!(compute_skill_version(&conn, id2), 2);
    }
}

#[cfg(test)]
mod jail_3762_tests {
    //! #3762 — the skills-import jail renders the jail RELATIONSHIP, not the
    //! jail.
    //!
    //! `handle_skill_register` interpolated the `std::io::Error` `Display` of
    //! the `SKILL.md` read (which carries the OS path text for the
    //! `std::fs::canonicalize`-resolved folder) into the MCP error, and the
    //! import-root escape refusal named the configured root. The fix renders
    //! a closed vocabulary — the stable `"skills-import root"` label, the
    //! caller's own `folder_path` echo, and the failure class keyed by
    //! `std::io::ErrorKind` — and keeps the absolute path on the operator
    //! log only. Absence (no resolved absolute path) is paired with presence
    //! (the label / the caller echo) on the same sink.

    use super::*;

    fn open_db() -> (rusqlite::Connection, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("test.db");
        let conn = crate::db::open(&path).expect("db::open");
        (conn, dir)
    }

    #[test]
    #[cfg(unix)]
    fn unreadable_skill_md_renders_kind_not_os_error_3762() {
        // Arm (h) #3517 — `handle_skill_register` reaches the identity
        // resolver, so hold the reader token for the whole body. The plain
        // test lock (not the unset guard) keeps arm (e) quiet: no
        // helper-routed mutation is added.
        let _envg = crate::identity::agent_id_env_test_lock();
        let (conn, dir) = open_db();
        // Route the folder through a symlinked parent so the caller-spelled
        // path and the canonicalized path genuinely differ: the echo must
        // stay the caller's spelling while the resolved spelling stays out.
        let actual = dir.path().join("actual-3762");
        std::fs::create_dir_all(actual.join("skill-3762-nomd")).expect("mkdir folder");
        std::os::unix::fs::symlink(&actual, dir.path().join("alias-3762")).expect("symlink");
        let folder = dir.path().join("alias-3762/skill-3762-nomd");
        let folder_spelling = folder.to_str().expect("utf8").to_owned();
        let canon_spelling = std::fs::canonicalize(&folder)
            .expect("canon folder")
            .to_str()
            .expect("utf8")
            .to_owned();
        assert_ne!(
            folder_spelling, canon_spelling,
            "precondition: the alias spelling and the resolved spelling differ"
        );

        let err = handle_skill_register(
            &conn,
            &json!({"folder_path": folder_spelling}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .expect_err("a folder without SKILL.md must be refused");
        assert!(
            !err.contains(&canon_spelling),
            "the resolved folder path must not reach the caller: {err}"
        );
        assert!(
            !err.contains("os error"),
            "no raw OS error text reaches the caller: {err}"
        );
        assert!(
            err.contains(&folder_spelling),
            "the caller's own folder echo stays: {err}"
        );
        assert_eq!(
            err,
            format!("cannot read SKILL.md in '{folder_spelling}': not found"),
            "closed vocabulary, byte-pinned: {err}"
        );
    }

    #[test]
    fn import_jail_escape_renders_label_not_path_3762() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("jail-3762");
        std::fs::create_dir_all(&root).expect("mkdir jail");
        let root_s = root.to_str().expect("utf8").to_owned();
        let canon_spelling = std::fs::canonicalize(&root)
            .expect("canon jail")
            .to_str()
            .expect("utf8")
            .to_owned();
        let outside = dir.path().join("elsewhere-3762");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        let outside_s = outside.to_str().expect("utf8").to_owned();

        let err = resolve_import_root(&outside_s, Some(&root_s))
            .expect_err("a sibling outside the jail must be refused");
        assert!(
            !err.contains(&canon_spelling),
            "the resolved jail path must not reach the caller: {err}"
        );
        assert!(
            err.contains("skills-import root"),
            "the caller gets the jail label: {err}"
        );
        assert_eq!(
            err,
            format!(
                "folder_path '{outside_s}' resolves outside the skills-import root (path-escape refused)"
            ),
            "closed vocabulary, byte-pinned: {err}"
        );
    }
}
