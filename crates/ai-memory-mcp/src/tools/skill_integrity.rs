// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8832 / #8834 — the single verified read path for skills.
//!
//! Every skill read funnel (`memory_skill_get`, `memory_skill_resource`,
//! `memory_skill_list`, `memory_skill_export`,
//! `memory_skill_compositional_context`, on MCP, HTTP and CLI) loads its row
//! through [`load_verified_skill`], which:
//!
//! 1. applies the skill's scope binding (`metadata._visibility`, stamped by
//!    `memory_skill_promote_from_reflection` with the NARROWEST scope of the
//!    reflection and its sources) to the read caller: a hidden skill is
//!    reported exactly as a missing one, so its existence is not disclosed;
//! 2. re-hashes every stored resource and refuses a resource whose bytes no
//!    longer match its stored digest, or that has no stored digest;
//! 3. recomputes the skill digest over the canonical frontmatter (which
//!    covers the scope binding), the body and the sorted resource digests,
//!    and refuses a row whose stored digest differs;
//! 4. verifies the Ed25519 signature of a signed row against the signer's
//!    enrolled public key, failing closed when that key is unavailable.
//!
//! Skills are a SQLite-only substrate: the PostgreSQL backend refuses every
//! skill route (`tests/skills_fail_closed_on_postgres_3183.rs`), so this is
//! the only implementation the invariant needs.

use rusqlite::{Connection, OptionalExtension as _};
use serde_json::{Map, Value, json};

use crate::errors::msg;
use crate::models::field_names;
use crate::models::namespace::MemoryScope;

use sha2::{Digest, Sha256};

#[path = "skill_integrity/metadata.rs"]
mod metadata;

pub use metadata::RegisterMetadataRefusal;
#[allow(unused_imports)] // Preserve pre-split crate::skill_integrity visibility
pub(crate) use metadata::binding_owner;
#[allow(unused_imports)] // Preserve pre-split crate::skill_integrity visibility
pub(super) use metadata::{RESERVED_META_KEY_PREFIX, carries_reserved_meta_key};
pub(super) use metadata::{VISIBILITY_META_KEY, is_reserved_meta_key};
pub(crate) use metadata::{bind_register_metadata, bound_register_may_supersede};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use metadata::{check_register_metadata, principal_is_resolved};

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

/// #8834 — why [`load_verified_skill`] refused a row. The class is a type,
/// never a match on message text (ERRORS-09): a caller that omits a row on
/// an integrity failure can still propagate a store failure with `?`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SkillLoadError {
    /// No such row, or a row the caller may not read (the same text, so the
    /// existence of a hidden skill is not disclosed).
    NotFound(String),
    /// The row's stored bytes fail verification: digest, resource digest,
    /// signature, signer, or an undecodable stored blob or column.
    Integrity(String),
    /// The store itself failed (prepare, query, row decode).
    Substrate(String),
}

impl SkillLoadError {
    /// The refusal text (the `msg::` constructor output).
    #[must_use]
    pub(super) fn message(&self) -> &str {
        match self {
            Self::NotFound(text) | Self::Integrity(text) | Self::Substrate(text) => text,
        }
    }
}

impl std::fmt::Display for SkillLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for SkillLoadError {}

/// The read handlers return `Result<_, String>`; `?` keeps the exact text.
impl From<SkillLoadError> for String {
    fn from(error: SkillLoadError) -> Self {
        match error {
            SkillLoadError::NotFound(text)
            | SkillLoadError::Integrity(text)
            | SkillLoadError::Substrate(text) => text,
        }
    }
}

/// Canonical frontmatter bytes for the skill digest.
///
/// The first six keys are the pre-#8832 surface (unchanged, so every skill
/// registered without a scope binding keeps its digest); the scope binding is
/// added only when `metadata` carries one.
///
/// # Errors
/// A JSON serialisation failure (not reachable for these value shapes).
pub(super) fn canonical_frontmatter(
    namespace: &str,
    name: &str,
    description: &str,
    license: Option<&str>,
    compatibility: Option<&str>,
    allowed_tools: &[String],
    metadata: &Value,
) -> Result<Vec<u8>, String> {
    let mut fm = json!({
        "namespace": namespace,
        "name": name,
        (field_names::DESCRIPTION): description,
        "license": license,
        (field_names::COMPATIBILITY): compatibility,
        (field_names::ALLOWED_TOOLS): allowed_tools,
    });
    if let (Some(binding), Value::Object(map)) = (metadata.get(VISIBILITY_META_KEY), &mut fm) {
        map.insert(VISIBILITY_META_KEY.to_string(), binding.clone());
    }
    serde_json::to_vec(&fm).map_err(|e| format!("frontmatter JSON error: {e}"))
}

/// #8832 — `true` when `caller` may read a skill with this scope binding.
///
/// `None` is the documented single-operator posture (no configured identity,
/// or an admin-gated HTTP route): every skill is readable. A skill with no
/// binding is a collective artefact (registered skills). A malformed binding
/// is readable by nobody but the local operator (fail closed). Otherwise the
/// canonical memory visibility predicate decides, over only the two keys the
/// binding carries.
#[must_use]
pub(super) fn skill_visible(
    id: &str,
    namespace: &str,
    metadata: &Value,
    caller: Option<&str>,
) -> bool {
    let Some(caller) = caller else {
        return true;
    };
    let Some(binding) = metadata.get(VISIBILITY_META_KEY) else {
        return true;
    };
    let Some(binding) = binding.as_object() else {
        return false;
    };
    let mut fields = Map::new();
    for key in [crate::META_KEY_SCOPE, crate::META_KEY_AGENT_ID] {
        if let Some(value) = binding.get(key) {
            fields.insert(key.to_string(), value.clone());
        }
    }
    crate::visibility::is_visible_by_fields(id, namespace, &Value::Object(fields), caller)
}

/// Breadth rank of a scope: lower is narrower.
const fn scope_breadth(scope: MemoryScope) -> u8 {
    match scope {
        MemoryScope::Private => 0,
        MemoryScope::Team => 1,
        MemoryScope::Unit => 2,
        MemoryScope::Org => 3,
        MemoryScope::Collective => 4,
    }
}

/// The effective scope of one promotion member, as the skill can express it.
///
/// An absent, non-string or unrecognised scope token is owner-private (the
/// visibility house rule, #2633); the legacy federation token is broad. A
/// team/unit/org member from another namespace is a subtree the skill's
/// namespace cannot express, so it narrows to private.
fn member_scope(skill_namespace: &str, member_namespace: &str, metadata: &Value) -> MemoryScope {
    let scope = match metadata.get(crate::META_KEY_SCOPE).and_then(Value::as_str) {
        Some(token) if crate::visibility::is_legacy_broad_scope(token) => MemoryScope::Collective,
        Some(token) => MemoryScope::from_str(token).unwrap_or(MemoryScope::Private),
        None => MemoryScope::Private,
    };
    match scope {
        MemoryScope::Team | MemoryScope::Unit | MemoryScope::Org
            if member_namespace != skill_namespace =>
        {
            MemoryScope::Private
        }
        other => other,
    }
}

/// #8832 — the narrowest scope over `(namespace, metadata)` members
/// (the reflection and every source it republishes). No member is private.
#[must_use]
pub(super) fn narrowest_scope<'a>(
    skill_namespace: &str,
    members: impl IntoIterator<Item = (&'a str, &'a Value)>,
) -> MemoryScope {
    members
        .into_iter()
        .map(|(ns, metadata)| member_scope(skill_namespace, ns, metadata))
        .min_by_key(|scope| scope_breadth(*scope))
        .unwrap_or(MemoryScope::Private)
}

/// One verified `skill_resources` row.
pub(super) struct VerifiedResource {
    pub(super) path: String,
    pub(super) kind: String,
    /// Decoded bytes; `None` for a reference-only resource.
    pub(super) content: Option<Vec<u8>>,
    pub(super) digest: Vec<u8>,
}

/// A `skills` row whose scope, digest and signature were checked.
pub(super) struct VerifiedSkill {
    pub(super) id: String,
    pub(super) namespace: String,
    pub(super) name: String,
    pub(super) description: String,
    pub(super) license: Option<String>,
    pub(super) compatibility: Option<String>,
    /// `None` when the column is NULL.
    pub(super) allowed_tools: Option<Vec<String>>,
    pub(super) metadata: Value,
    pub(super) body: Vec<u8>,
    pub(super) digest: Vec<u8>,
    pub(super) signing_agent: Option<String>,
    pub(super) signature_verified: bool,
    pub(super) created_at: i64,
    pub(super) superseded_by: Option<String>,
    pub(super) retired_at: Option<i64>,
    pub(super) retired_by: Option<String>,
    pub(super) retire_reason: Option<String>,
    /// Ordered by path.
    pub(super) resources: Vec<VerifiedResource>,
}

/// Raw `skills` columns in [`SKILL_COLUMNS`] order.
type SkillRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<String>,
    i64,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

const SKILL_COLUMNS: &str = "id, namespace, name, description, license, compatibility, \
     allowed_tools, metadata, body_blob, digest, signature, signing_agent, created_at, \
     superseded_by, retired_at, retired_by, retire_reason";

/// Row mapper for [`SKILL_COLUMNS`]. The driver error stays inside the
/// driver's own `Result`; the caller maps it through `mcp_foreign_err`.
fn skill_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SkillRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
    ))
}

fn read_skill_row(conn: &Connection, skill_id: &str) -> Result<Option<SkillRow>, String> {
    conn.query_row(
        &format!("SELECT {SKILL_COLUMNS} FROM skills WHERE id = ?1"),
        [skill_id],
        skill_row,
    )
    .optional()
    .map_err(|e| crate::error_text::mcp_foreign_err("skill read", e))
}

/// Raw `(path, kind, content_blob, digest)` resource rows, ordered by path.
type ResourceRow = (String, String, Option<Vec<u8>>, Option<Vec<u8>>);

/// Row mapper for the `skill_resources` projection below.
fn resource_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ResourceRow> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn read_resource_rows(conn: &Connection, skill_id: &str) -> Result<Vec<ResourceRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT resource_path, resource_kind, content_blob, digest \
             FROM skill_resources WHERE skill_id = ?1 ORDER BY resource_path",
        )
        .map_err(|e| crate::error_text::mcp_foreign_err("resources prepare", e))?;
    let rows = stmt
        .query_map([skill_id], resource_row)
        .map_err(|e| crate::error_text::mcp_foreign_err("resources query", e))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| crate::error_text::mcp_foreign_err("resources row", e))
}

fn decode_resource(path: &str, blob: &[u8]) -> Result<Vec<u8>, String> {
    crate::skill_zstd::decode_all_bounded(blob).map_err(|e| msg::zstd_decompress_resource(path, e))
}

/// #9174 R2 / C10 — a resource-level refusal names a STORED resource path and
/// a decode refusal carries the decoder message: that detail goes to the
/// operator log, and every read surface (MCP, HTTP, CLI, export) gets the fixed
/// skill-level text, so no surface can forward it (fail closed by construction).
fn withhold_stored_detail(skill_id: &str, detail: &str) -> String {
    tracing::error!(
        target: crate::error_text::TRACE_TARGET,
        skill_id,
        error = %detail,
        "skill read refused; the stored detail stays on the operator log"
    );
    if detail.starts_with(msg::ZSTD_DECOMPRESS_PREFIX) {
        msg::SKILL_RESOURCE_UNDECODABLE.to_owned()
    } else {
        msg::skill_integrity_failed(skill_id)
    }
}

/// Verify one resource row; the digest it contributes is the stored one.
fn verify_resource(skill_id: &str, row: ResourceRow) -> Result<VerifiedResource, String> {
    let (path, kind, blob, stored) = row;
    let Some(digest) = stored else {
        return Err(msg::skill_resource_digest_missing(&path, skill_id));
    };
    let content = match blob {
        Some(blob) => {
            let bytes = decode_resource(&path, &blob)?;
            if resource_digest(&bytes) != digest {
                return Err(msg::skill_resource_digest_mismatch(&path, skill_id));
            }
            Some(bytes)
        }
        None => None,
    };
    Ok(VerifiedResource {
        path,
        kind,
        content,
        digest,
    })
}

/// Verify the Ed25519 signature of a signed row over its digest: `Ok(false)`
/// for an unsigned row (no signature AND no signer), `Ok(true)` for a
/// signature that verifies. A row that names a signer but carries no
/// signature is refused (#8834): it is either a stripped signature or a
/// self-asserted signer, and neither may read as a signed skill.
fn verify_signature(
    conn: &Connection,
    skill_id: &str,
    digest: &[u8],
    signature: Option<&[u8]>,
    signing_agent: Option<&str>,
    created_at: i64,
) -> Result<bool, String> {
    let signing_agent = signing_agent.filter(|agent| !agent.is_empty());
    let Some(signature) = signature else {
        return match signing_agent {
            Some(_) => Err(msg::skill_signature_missing(skill_id)),
            None => Ok(false),
        };
    };
    let keys = match signing_agent {
        Some(agent) => crate::db::lookup_verifying_keys_at_sqlite(conn, agent, Some(created_at))
            .map_err(|_| msg::skill_signer_key_unavailable(skill_id))?,
        None => Vec::new(),
    };
    if keys.is_empty() {
        return Err(msg::skill_signer_key_unavailable(skill_id));
    }
    crate::identity::verify::verify_strict_with_any_key(&keys, digest, signature)
        .map(|_| true)
        .ok_or_else(|| msg::skill_signature_invalid(skill_id))
}

/// #8832 / #8834 — load one skill for `caller`, or refuse.
///
/// # Errors
/// - [`SkillLoadError::NotFound`] (`skill not found: <id>`) for a missing row
///   AND for a row the caller may not read (no existence disclosure). A row
///   whose metadata column does not parse has an unreadable scope binding,
///   so it is reported the same way to every caller but the local operator.
/// - [`SkillLoadError::Integrity`] (`skill integrity check failed: ...`) for a
///   digest, resource digest or signature failure, a signer named without a
///   signature, a key that is unavailable to verify it, or a corrupt or
///   oversize stored blob or column.
/// - [`SkillLoadError::Substrate`] when the store itself fails.
pub(super) fn load_verified_skill(
    conn: &Connection,
    skill_id: &str,
    caller: Option<&str>,
) -> Result<VerifiedSkill, SkillLoadError> {
    use SkillLoadError::{Integrity, NotFound, Substrate};
    let Some((
        id,
        namespace,
        name,
        description,
        license,
        compatibility,
        allowed_tools_json,
        metadata_json,
        body_blob,
        stored_digest,
        signature,
        signing_agent,
        created_at,
        superseded_by,
        retired_at,
        retired_by,
        retire_reason,
    )) = read_skill_row(conn, skill_id).map_err(Substrate)?
    else {
        return Err(NotFound(msg::skill_not_found(skill_id)));
    };

    // #8832 (security L1) — the scope check runs BEFORE any integrity
    // verdict. The binding lives in the metadata column, so a column that
    // does not parse is a binding nobody but the local operator may read
    // (the same fail-closed rule as a malformed binding): a non-owner sees
    // `skill not found`, never an integrity text that discloses the row.
    let metadata: Value = match serde_json::from_str(&metadata_json) {
        Ok(metadata) => metadata,
        Err(_) if caller.is_some() => return Err(NotFound(msg::skill_not_found(skill_id))),
        Err(_) => return Err(Integrity(msg::skill_digest_mismatch(&id))),
    };
    if !skill_visible(&id, &namespace, &metadata, caller) {
        return Err(NotFound(msg::skill_not_found(skill_id)));
    }

    let body = crate::skill_zstd::decode_all_bounded(body_blob.as_slice()).map_err(|e| {
        tracing::error!(
            target: crate::error_text::TRACE_TARGET,
            skill_id = %id,
            error = %e,
            "skill read refused; the decoder message stays on the operator log"
        );
        Integrity(msg::SKILL_BODY_UNDECODABLE.to_owned())
    })?;

    let resources = read_resource_rows(conn, &id)
        .map_err(Substrate)?
        .into_iter()
        .map(|row| verify_resource(&id, row))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|detail| Integrity(withhold_stored_detail(&id, &detail)))?;

    let allowed_tools: Option<Vec<String>> = allowed_tools_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| Integrity(msg::skill_digest_mismatch(&id)))?;

    let canonical_fm = canonical_frontmatter(
        &namespace,
        &name,
        &description,
        license.as_deref(),
        compatibility.as_deref(),
        allowed_tools.as_deref().unwrap_or_default(),
        &metadata,
    )
    .map_err(Substrate)?;
    let digest = compute_skill_digest(
        &canonical_fm,
        &body,
        resources.iter().map(|r| r.digest.clone()).collect(),
    );
    if digest != stored_digest {
        return Err(Integrity(msg::skill_digest_mismatch(&id)));
    }

    let signature_verified = verify_signature(
        conn,
        &id,
        &digest,
        signature.as_deref(),
        signing_agent.as_deref(),
        created_at,
    )
    .map_err(Integrity)?;
    // #8834 — a signer is served only when its signature verified: no read
    // funnel can return an unverified attribution, by construction.
    let signing_agent = signing_agent.filter(|_| signature_verified);

    Ok(VerifiedSkill {
        id,
        namespace,
        name,
        description,
        license,
        compatibility,
        allowed_tools,
        metadata,
        body,
        digest,
        signing_agent,
        signature_verified,
        created_at,
        superseded_by,
        retired_at,
        retired_by,
        retire_reason,
        resources,
    })
}

/// Test-fixture helper: recompute and store the digests of a skill row that
/// a test inserted by hand (fake digests), so the verified read path serves
/// it. Resource digests are recomputed from their content; any signature and
/// signer are cleared (a resealed row is unsigned). An `allowed_tools` column
/// that does not parse is sealed as an empty list, so the read path still
/// refuses it.
///
/// #8834 (code LOW 4) — compiled only for unit tests and the `test-support`
/// feature (enabled for integration tests by the dev-dependency on this
/// crate), so a digest-rewriting primitive never ships in the release lib.
///
/// # Errors
/// A missing row, unparseable metadata, an undecodable blob, or a SQLite
/// failure.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reseal_skill_digest_for_tests(conn: &Connection, skill_id: &str) -> anyhow::Result<()> {
    let row = read_skill_row(conn, skill_id)
        .map_err(crate::errors::refusal)?
        .ok_or_else(|| crate::errors::refusal(msg::skill_not_found(skill_id)))?;
    let (_, namespace, name, description, license, compatibility, tools, metadata, body, ..) = row;
    let metadata: Value = serde_json::from_str(&metadata)?;
    let tools: Vec<String> = tools
        .as_deref()
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or_default();
    let body = crate::skill_zstd::decode_all_bounded(body.as_slice())
        .map_err(|e| crate::errors::refusal(msg::zstd_decompress_body(e)))?;
    let mut digests = Vec::new();
    for (path, _, blob, stored) in
        read_resource_rows(conn, skill_id).map_err(crate::errors::refusal)?
    {
        let digest = match (blob, stored) {
            (Some(blob), _) => {
                resource_digest(&decode_resource(&path, &blob).map_err(crate::errors::refusal)?)
            }
            (None, Some(stored)) => stored,
            (None, None) => resource_digest(&[]),
        };
        conn.execute(
            "UPDATE skill_resources SET digest = ?1 WHERE skill_id = ?2 AND resource_path = ?3",
            rusqlite::params![digest, skill_id, path],
        )?;
        digests.push(digest);
    }
    let fm = canonical_frontmatter(
        &namespace,
        &name,
        &description,
        license.as_deref(),
        compatibility.as_deref(),
        &tools,
        &metadata,
    )
    .map_err(crate::errors::refusal)?;
    let digest = compute_skill_digest(&fm, &body, digests);
    conn.execute(
        "UPDATE skills SET digest = ?1, signature = NULL, signing_agent = NULL WHERE id = ?2",
        rusqlite::params![digest, skill_id],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "skill_integrity/skill_integrity_tests.rs"]
mod skill_integrity_tests;

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) const NS: &str = "ns-8832";
    pub(super) const SELF: &str = "ai:owner-8832";

    /// #8832 (B-10) — no binding at all without a resolved principal; every
    /// other reserved key keeps its own refusal and plain metadata passes.
    #[test]
    fn register_binding_requires_a_resolved_principal_8832() {
        let unresolved = [
            "",
            "anonymous:req-1",
            "anonymous:invalid",
            "host:node-1",
            "system",
            "daemon",
            "has space",
        ];
        for principal in unresolved {
            assert!(!principal_is_resolved(principal), "{principal:?}");
            for binding in [
                json!({"scope": "private", "agent_id": principal}),
                json!({"scope": "private", "agent_id": SELF}),
                json!("collective"),
            ] {
                assert_eq!(
                    check_register_metadata(
                        &json!({ VISIBILITY_META_KEY: binding }),
                        NS,
                        principal
                    ),
                    Err(RegisterMetadataRefusal::UnresolvedPrincipal),
                    "{principal:?} {binding}"
                );
            }
            assert_eq!(
                check_register_metadata(&json!({"_k": 1}), NS, principal),
                Err(RegisterMetadataRefusal::ReservedKey)
            );
            assert_eq!(
                check_register_metadata(&json!({"k": 1}), NS, principal),
                Ok(())
            );
        }
        for principal in [SELF, "alice", "acme/eng/owner", "ai:claude@host-1"] {
            assert!(principal_is_resolved(principal), "{principal}");
        }
    }
}
