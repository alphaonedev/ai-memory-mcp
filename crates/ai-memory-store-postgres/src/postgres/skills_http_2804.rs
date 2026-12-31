// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#2804` (`#2803`) — Native PostgreSQL implementation of all 8 `/api/v1/skill/*`
//! HTTP routes (`register`, `list`, `get`, `resource`, `export`, `promote`,
//! `compose`, `retire`, `delete`) backed by the `v112` `skills` and
//! `skill_resources` tables.

use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use ed25519_dalek::Signer as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use uuid::Uuid;

use ai_memory_core::models::field_names;
use ai_memory_core::models::verifier_kind::{QuorumProfile, VerifierKind};
use ai_memory_sal::sal_v110::{
    DEFAULT_DELTA_CLAMP_FIXED, SkillOutcomeSample, fold_skill_outcomes, server_now_epoch_secs,
};
use ai_memory_sal::{CallerContext, MemoryStoreCore as _, StoreError, StoreResult};
use ai_memory_security::identity::keypair::AgentKeypair;

const MAX_SKILL_VERSION_HOPS: usize = 10_000;
const ZSTD_LEVEL: i32 = 3;
const MAX_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024;
const SKILL_EXPORT_ROOT_ENV: &str = "AI_MEMORY_SKILLS_EXPORT_ROOT";
const COL_CONTENT_BLOB: &str = "content_blob";
const COL_RESOURCE_KIND: &str = "resource_kind";
const META_COMPOSES_WITH_REFLECTIONS: &str = "composes_with_reflections";
const PARAM_INLINE_SKILL: &str = "inline_skill";
const FIELD_REFLECTIONS: &str = "reflections";
const FIELD_SUPERSEDES: &str = "supersedes";
const ERR_READ_VERIFIER_KIND: &str = "read verifier_kind";

#[derive(Debug, Clone)]
struct PgSkillRow {
    id: String,
    namespace: String,
    name: String,
    description: String,
    license: Option<String>,
    compatibility: Option<String>,
    allowed_tools: Option<String>,
    metadata_str: String,
    body_blob: Vec<u8>,
    digest: Vec<u8>,
    signature: Option<Vec<u8>>,
    signing_agent: Option<String>,
    created_at: i64,
    superseded_by: Option<String>,
    retired_at: Option<i64>,
    retired_by: Option<String>,
    retire_reason: Option<String>,
}

fn invalid_input(detail: impl Into<String>) -> StoreError {
    StoreError::InvalidInput {
        detail: detail.into(),
    }
}

fn zstd_compress(raw: &[u8]) -> StoreResult<Vec<u8>> {
    zstd::encode_all(raw, ZSTD_LEVEL)
        .map_err(|e| invalid_input(format!("skill zstd compress failed: {e}")))
}

fn zstd_decompress_bounded(blob: &[u8]) -> StoreResult<Vec<u8>> {
    use std::io::Read as _;
    let dec = zstd::Decoder::new(blob)
        .map_err(|e| invalid_input(format!("skill zstd decode init failed: {e}")))?;
    let mut out = Vec::new();
    dec.take((MAX_DECOMPRESSED_BYTES as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| invalid_input(format!("skill zstd decode failed: {e}")))?;
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(invalid_input(
            "skill payload exceeds maximum decompressed size",
        ));
    }
    Ok(out)
}

fn sha256_bytes(data: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().to_vec()
}

fn validate_rel_resource_path(rel: &str) -> StoreResult<()> {
    let p = Path::new(rel);
    if rel.trim().is_empty() || p.is_absolute() {
        return Err(invalid_input(format!(
            "invalid resource_path '{rel}': must be non-empty relative path"
        )));
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(invalid_input(format!(
                    "invalid resource_path '{rel}': path traversal not allowed"
                )));
            }
        }
    }
    Ok(())
}

fn validate_skill_name(name: &str) -> StoreResult<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(invalid_input("skill name must be 1..=128 characters"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(invalid_input(
            "skill name may only contain ASCII alphanumerics, '-', '_', or '.'",
        ));
    }
    Ok(())
}

fn row_from_pg(r: &sqlx::postgres::PgRow) -> StoreResult<PgSkillRow> {
    Ok(PgSkillRow {
        id: r
            .try_get("id")
            .map_err(|e| super::to_store_err("skill id", e))?,
        namespace: r
            .try_get("namespace")
            .map_err(|e| super::to_store_err("skill namespace", e))?,
        name: r
            .try_get("name")
            .map_err(|e| super::to_store_err("skill name", e))?,
        description: r
            .try_get(field_names::DESCRIPTION)
            .map_err(|e| super::to_store_err("skill description", e))?,
        license: r
            .try_get("license")
            .map_err(|e| super::to_store_err("skill license", e))?,
        compatibility: r
            .try_get(field_names::COMPATIBILITY)
            .map_err(|e| super::to_store_err("skill compatibility", e))?,
        allowed_tools: r
            .try_get(field_names::ALLOWED_TOOLS)
            .map_err(|e| super::to_store_err("skill allowed_tools", e))?,
        metadata_str: r
            .try_get("metadata")
            .map_err(|e| super::to_store_err("skill metadata", e))?,
        body_blob: r
            .try_get("body_blob")
            .map_err(|e| super::to_store_err("skill body_blob", e))?,
        digest: r
            .try_get("digest")
            .map_err(|e| super::to_store_err("skill digest", e))?,
        signature: r
            .try_get("signature")
            .map_err(|e| super::to_store_err("skill signature", e))?,
        signing_agent: r
            .try_get(field_names::SIGNING_AGENT)
            .map_err(|e| super::to_store_err("skill signing_agent", e))?,
        created_at: r
            .try_get(field_names::CREATED_AT)
            .map_err(|e| super::to_store_err("skill created_at", e))?,
        superseded_by: r
            .try_get(field_names::SUPERSEDED_BY)
            .map_err(|e| super::to_store_err("skill superseded_by", e))?,
        retired_at: r
            .try_get(field_names::RETIRED_AT)
            .map_err(|e| super::to_store_err("skill retired_at", e))?,
        retired_by: r
            .try_get(field_names::RETIRED_BY)
            .map_err(|e| super::to_store_err("skill retired_by", e))?,
        retire_reason: r
            .try_get(field_names::RETIRE_REASON)
            .map_err(|e| super::to_store_err("skill retire_reason", e))?,
    })
}

fn verify_body_digest(row: &PgSkillRow) -> StoreResult<String> {
    let raw = zstd_decompress_bounded(&row.body_blob)?;
    let actual = sha256_bytes(&raw);
    if actual != row.digest {
        return Err(StoreError::IntegrityFailed {
            detail: format!("skill {} body digest mismatch", row.id),
        });
    }
    String::from_utf8(raw)
        .map_err(|e| invalid_input(format!("skill {} body not UTF-8: {e}", row.id)))
}

const ERR_EXPORT_TRAVERSAL: &str = "target_folder must not contain parent-directory traversal";
const ERR_EXPORT_ESCAPE: &str = "target_folder escapes the allowed skills export root";

fn strip_export_jail_relative(
    req: &Path,
    jail_root: &Path,
    canon_root: &Path,
) -> StoreResult<PathBuf> {
    if req
        .components()
        .any(|comp| matches!(comp, Component::ParentDir))
    {
        return Err(invalid_input(ERR_EXPORT_TRAVERSAL));
    }
    if !req.is_absolute() {
        return Ok(req.to_path_buf());
    }
    if let Ok(rel) = req.strip_prefix(canon_root) {
        return Ok(rel.to_path_buf());
    }
    if let Ok(rel) = req.strip_prefix(jail_root) {
        return Ok(rel.to_path_buf());
    }
    // Resolve the deepest existing ancestor (e.g. macOS `/var` -> `/private/var`)
    // before refusing an absolute path outside the jail.
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = req;
    loop {
        if let Ok(canon_base) = std::fs::canonicalize(cursor) {
            let mut resolved = canon_base;
            for seg in tail.iter().rev() {
                resolved.push(seg);
            }
            return resolved
                .strip_prefix(canon_root)
                .map(Path::to_path_buf)
                .map_err(|_| invalid_input(ERR_EXPORT_ESCAPE));
        }
        let Some(name) = cursor.file_name() else {
            return Err(invalid_input(ERR_EXPORT_ESCAPE));
        };
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return Err(invalid_input(ERR_EXPORT_ESCAPE));
        };
        cursor = parent;
    }
}

fn create_dir_secure(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn resolve_export_jail(target_folder: &str, fallback_root: &Path) -> StoreResult<PathBuf> {
    let jail_root = match std::env::var(SKILL_EXPORT_ROOT_ENV) {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v.trim()),
        _ => fallback_root.to_path_buf(),
    };
    std::fs::create_dir_all(&jail_root)
        .map_err(|e| invalid_input(format!("create export jail root failed: {e}")))?;
    let canon_root = std::fs::canonicalize(&jail_root)
        .map_err(|e| invalid_input(format!("canonicalize export jail root: {e}")))?;
    let rel = strip_export_jail_relative(Path::new(target_folder), &jail_root, &canon_root)?;
    let mut walk = canon_root.clone();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let seg_str = seg.to_str().ok_or_else(|| {
                    invalid_input("target_folder contains non-UTF-8 path component")
                })?;
                if seg_str.is_empty()
                    || seg_str.contains('\0')
                    || seg_str.contains('/')
                    || seg_str.contains('\\')
                {
                    return Err(invalid_input(
                        "target_folder contains invalid path component",
                    ));
                }
                walk.push(seg_str);
                match std::fs::symlink_metadata(&walk) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                            return Err(invalid_input(
                                "target_folder resolves through a symlink or non-directory",
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        create_dir_secure(&walk).map_err(|ce| {
                            invalid_input(format!("create export folder failed: {ce}"))
                        })?;
                    }
                    Err(e) => {
                        return Err(invalid_input(format!("stat export folder failed: {e}")));
                    }
                }
            }
            Component::ParentDir => {
                return Err(invalid_input(ERR_EXPORT_TRAVERSAL));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid_input(ERR_EXPORT_ESCAPE));
            }
        }
    }
    let canon_target = std::fs::canonicalize(&walk)
        .map_err(|e| invalid_input(format!("canonicalize export folder: {e}")))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(invalid_input(
            "target_folder resolves outside the allowed skills export root",
        ));
    }
    Ok(canon_target)
}

/// Parse an `inline_skill` markdown document with YAML frontmatter
/// (`---\nkey: value\n---\n<body>`) into `(name, description, namespace, body)`.
fn parse_inline_skill_doc(raw: &str) -> StoreResult<(String, String, Option<String>, String)> {
    let trimmed = raw.trim_start();
    let Some(after_open) = trimmed
        .strip_prefix("---\n")
        .or_else(|| trimmed.strip_prefix("---\r\n"))
    else {
        return Err(invalid_input(
            "inline_skill must start with YAML frontmatter delimiter '---'",
        ));
    };
    let close_idx = after_open
        .find("\n---")
        .ok_or_else(|| invalid_input("inline_skill missing closing '---' frontmatter delimiter"))?;
    let fm_str = &after_open[..close_idx];
    let rest = &after_open[close_idx + 4..];
    let body = rest
        .strip_prefix("\r\n")
        .or_else(|| rest.strip_prefix('\n'))
        .unwrap_or(rest)
        .trim()
        .to_string();
    let mut name = String::new();
    let mut description = String::new();
    let mut namespace: Option<String> = None;
    for line in fm_str.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match key {
                "name" => name = val.to_string(),
                field_names::DESCRIPTION => description = val.to_string(),
                "namespace" if !val.is_empty() => namespace = Some(val.to_string()),
                _ => {}
            }
        }
    }
    if name.is_empty() {
        return Err(invalid_input("inline_skill frontmatter requires 'name'"));
    }
    if body.is_empty() {
        return Err(invalid_input("inline_skill body must not be empty"));
    }
    Ok((name, description, namespace, body))
}

/// M-3: write `data` to `dst` under `out_dir` without following any symlink
/// along intermediate components or the leaf file, verifying the canonicalized
/// parent stays strictly inside `out_dir`.
fn write_export_file_no_symlink(out_dir: &Path, dst: &Path, data: &[u8]) -> StoreResult<()> {
    let canon_root = std::fs::canonicalize(out_dir)
        .map_err(|e| invalid_input(format!("canonicalize export root failed: {e}")))?;
    let rel = dst
        .strip_prefix(out_dir)
        .map_err(|_| invalid_input("export destination escapes export root"))?;
    let mut walk = canon_root.clone();
    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            if let Component::Normal(seg) = comp {
                walk.push(seg);
                match std::fs::symlink_metadata(&walk) {
                    Ok(m) => {
                        if m.file_type().is_symlink() || !m.file_type().is_dir() {
                            return Err(invalid_input(format!(
                                "refusing symlink or non-directory export parent: {}",
                                walk.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        std::fs::create_dir(&walk).map_err(|ce| {
                            invalid_input(format!("create resource dir failed: {ce}"))
                        })?;
                    }
                    Err(e) => {
                        return Err(invalid_input(format!("stat export parent failed: {e}")));
                    }
                }
            }
        }
    }
    let canon_parent = std::fs::canonicalize(&walk)
        .map_err(|e| invalid_input(format!("canonicalize export parent failed: {e}")))?;
    if !canon_parent.starts_with(&canon_root) {
        return Err(invalid_input("export parent escapes jailed root"));
    }
    let leaf = rel
        .file_name()
        .ok_or_else(|| invalid_input("export target missing file name"))?;
    let final_path = canon_parent.join(leaf);
    if let Ok(m) = std::fs::symlink_metadata(&final_path)
        && m.file_type().is_symlink()
    {
        return Err(invalid_input(format!(
            "refusing to overwrite symlink export target: {}",
            final_path.display()
        )));
    }
    ai_memory_core::log_paths::write_file_replacing_nofollow(&final_path, data)
        .map_err(|e| invalid_input(format!("write export file failed: {e}")))?;
    Ok(())
}

/// Single-query SQL for `GET /api/v1/skill/list` on PostgreSQL (`#2804`, Lens 4 H-4):
/// - Filters `superseded_by IS NULL`, optional `namespace` (`$1`), optional
///   `include_retired` (`$2`), and optional case-insensitive literal substring
///   `needle` (`$3`, via `strpos(lower(...), $3)`) inside the `heads` CTE first.
/// - Computes lineage `version` counts for all matching heads in ONE cycle-safe
///   `WITH RECURSIVE` CTE (zero per-row `compute_pg_skill_version` N+1 queries).
/// - Omits `body_blob` from the metadata-only discovery list (avoiding wasted
///   BYTEA transfer and Zstd decompression for every row).
const SQL_PG_SKILL_LIST: &str = "\
WITH RECURSIVE heads AS (
    SELECT id, namespace, name, description, license, compatibility,
           allowed_tools, metadata, digest, signature,
           signing_agent, created_at, superseded_by, retired_at,
           retired_by, retire_reason
    FROM skills
    WHERE superseded_by IS NULL
      AND ($1::TEXT IS NULL OR namespace = $1)
      AND ($2::BOOL OR retired_at IS NULL)
      AND ($3::TEXT IS NULL OR strpos(lower(name || ' ' || description || ' ' || namespace), $3) > 0)
    ORDER BY created_at DESC, id ASC
    LIMIT 1001
),
lineage AS (
    SELECT h.id AS head_id,
           h.id AS cur_id,
           1::BIGINT AS depth,
           ARRAY[h.id]::TEXT[] AS visited
    FROM heads h
    UNION ALL
    SELECT l.head_id,
           s.id AS cur_id,
           l.depth + 1,
           l.visited || s.id
    FROM lineage l
    JOIN skills s ON s.superseded_by = l.cur_id
    WHERE l.depth < 10001
      AND NOT (s.id = ANY(l.visited))
),
versions AS (
    SELECT head_id, MAX(depth) AS version
    FROM lineage
    GROUP BY head_id
)
SELECT h.id, h.namespace, h.name, h.description, h.license, h.compatibility,
       h.allowed_tools, h.metadata, h.digest, h.signature,
       h.signing_agent, h.created_at, h.superseded_by, h.retired_at,
       h.retired_by, h.retire_reason,
       COALESCE(v.version, 1::BIGINT) AS version
FROM heads h
LEFT JOIN versions v ON v.head_id = h.id
ORDER BY h.created_at DESC, h.id ASC";

/// Blocking helper executed inside `tokio::task::spawn_blocking` for
/// [`super::PostgresStore::pg_skill_export`] so Zstd decompression, SHA-256
/// verification, export-jail canonicalization, and `O_NOFOLLOW` disk writes
/// never block Tokio runtime workers.
fn export_skill_to_disk_blocking(
    row: &PgSkillRow,
    resources: Vec<(String, Option<Vec<u8>>, Option<Vec<u8>>)>,
    target_folder: &str,
    fallback_root: &Path,
) -> StoreResult<(PathBuf, Vec<String>)> {
    let body = verify_body_digest(row)?;
    let out_dir = resolve_export_jail(target_folder, fallback_root)?;
    let skill_md = out_dir.join("SKILL.md");
    write_export_file_no_symlink(&out_dir, &skill_md, body.as_bytes())?;

    let mut written_files = vec!["SKILL.md".to_string()];
    for (rp, blob, exp) in resources {
        validate_rel_resource_path(&rp)?;
        if let Some(b) = blob {
            let raw = zstd_decompress_bounded(&b)?;
            let actual = sha256_bytes(&raw);
            if let Some(ref e_dig) = exp
                && e_dig != &actual
            {
                return Err(StoreError::IntegrityFailed {
                    detail: format!("resource '{rp}' digest mismatch during export"),
                });
            }
            let dst = out_dir.join("resources").join(&rp);
            write_export_file_no_symlink(&out_dir, &dst, &raw)?;
            written_files.push(format!("resources/{rp}"));
        }
    }
    Ok((out_dir, written_files))
}

impl super::PostgresStore {
    async fn load_pg_skill_row(&self, skill_id: &str) -> StoreResult<PgSkillRow> {
        let row = sqlx::query(
            "SELECT id, namespace, name, description, license, compatibility, \
                    allowed_tools, metadata, body_blob, digest, signature, \
                    signing_agent, created_at, superseded_by, retired_at, \
                    retired_by, retire_reason \
             FROM skills WHERE id = $1",
        )
        .bind(skill_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| super::to_store_err("select skill by id", e))?
        .ok_or_else(|| StoreError::NotFound {
            id: skill_id.to_string(),
        })?;
        row_from_pg(&row)
    }

    async fn compute_pg_skill_version(&self, skill_id: &str) -> StoreResult<u64> {
        let mut version: u64 = 1;
        let mut cur = skill_id.to_string();
        for _ in 0..MAX_SKILL_VERSION_HOPS {
            let prev: Option<String> =
                sqlx::query_scalar("SELECT id FROM skills WHERE superseded_by = $1 LIMIT 1")
                    .bind(&cur)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| super::to_store_err("skill version walk", e))?;
            match prev {
                Some(p) => {
                    version += 1;
                    cur = p;
                }
                None => break,
            }
        }
        Ok(version)
    }

    /// `POST /api/v1/skill` on PostgreSQL (`#2804`).
    ///
    /// # Errors
    /// Propagates record-stop refusal, validation, or SQL errors.
    pub async fn pg_skill_register(
        &self,
        params: &Value,
        kp: Option<&AgentKeypair>,
        caller: &str,
    ) -> StoreResult<Value> {
        self.gate_record_stop().await?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| super::to_store_err("begin pg_skill_register tx", e))?;
        let (id, mut resp) = self
            .pg_skill_register_in_tx(&mut tx, params, kp, caller)
            .await?;
        tx.commit()
            .await
            .map_err(|e| super::to_store_err("commit pg_skill_register", e))?;
        let version = self.compute_pg_skill_version(&id).await?;
        if let Some(obj) = resp.as_object_mut() {
            obj.insert("version".to_string(), json!(version));
        }
        Ok(resp)
    }

    /// `GET /api/v1/skill/list` on PostgreSQL (`#2804`).
    ///
    /// Executes ONE single `WITH RECURSIVE` query that filters namespace,
    /// retired status, and optional substring `filter` first, computes all
    /// version counts without N+1 round-trips, and omits `body_blob` on the
    /// metadata-only discovery path.
    ///
    /// # Errors
    /// Propagates SQL errors.
    pub async fn pg_skill_list(
        &self,
        namespace: Option<&str>,
        filter: Option<&str>,
        include_retired: bool,
    ) -> StoreResult<Value> {
        let needle = filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let rows = sqlx::query(SQL_PG_SKILL_LIST)
            .bind(namespace)
            .bind(include_retired)
            .bind(needle.as_deref())
            .fetch_all(&self.pool)
            .await
            .map_err(|e| super::to_store_err("list pg skills", e))?;

        let mut skills = Vec::with_capacity(rows.len());
        for r in &rows {
            let id: String = r
                .try_get("id")
                .map_err(|e| super::to_store_err("skill id", e))?;
            let ns: String = r
                .try_get("namespace")
                .map_err(|e| super::to_store_err("skill namespace", e))?;
            let name: String = r
                .try_get("name")
                .map_err(|e| super::to_store_err("skill name", e))?;
            let description: String = r
                .try_get(field_names::DESCRIPTION)
                .map_err(|e| super::to_store_err("skill description", e))?;
            let license: Option<String> = r
                .try_get("license")
                .map_err(|e| super::to_store_err("skill license", e))?;
            let compatibility: Option<String> = r
                .try_get(field_names::COMPATIBILITY)
                .map_err(|e| super::to_store_err("skill compatibility", e))?;
            let allowed_tools: Option<String> = r
                .try_get(field_names::ALLOWED_TOOLS)
                .map_err(|e| super::to_store_err("skill allowed_tools", e))?;
            let metadata_str: String = r
                .try_get("metadata")
                .map_err(|e| super::to_store_err("skill metadata", e))?;
            let digest: Vec<u8> = r
                .try_get("digest")
                .map_err(|e| super::to_store_err("skill digest", e))?;
            let signature: Option<Vec<u8>> = r
                .try_get("signature")
                .map_err(|e| super::to_store_err("skill signature", e))?;
            let signing_agent: Option<String> = r
                .try_get(field_names::SIGNING_AGENT)
                .map_err(|e| super::to_store_err("skill signing_agent", e))?;
            let created_at: i64 = r
                .try_get(field_names::CREATED_AT)
                .map_err(|e| super::to_store_err("skill created_at", e))?;
            let retired_at: Option<i64> = r
                .try_get(field_names::RETIRED_AT)
                .map_err(|e| super::to_store_err("skill retired_at", e))?;
            let retired_by: Option<String> = r
                .try_get(field_names::RETIRED_BY)
                .map_err(|e| super::to_store_err("skill retired_by", e))?;
            let retire_reason: Option<String> = r
                .try_get(field_names::RETIRE_REASON)
                .map_err(|e| super::to_store_err("skill retire_reason", e))?;
            let version_i64: i64 = r
                .try_get("version")
                .map_err(|e| super::to_store_err("skill version", e))?;
            let version = u64::try_from(version_i64).unwrap_or(1);
            let meta: Value = serde_json::from_str(&metadata_str).unwrap_or_else(|_| json!({}));
            skills.push(json!({
                "id": id,
                "skill_id": id,
                "namespace": ns,
                "name": name,
                (field_names::DESCRIPTION): description,
                "version": version,
                "license": license,
                (field_names::COMPATIBILITY): compatibility,
                (field_names::ALLOWED_TOOLS): allowed_tools,
                "metadata": meta,
                "digest": hex::encode(&digest),
                (field_names::SIGNING_AGENT): signing_agent,
                "signed": signature.is_some(),
                (field_names::CREATED_AT): created_at,
                "retired": retired_at.is_some(),
                (field_names::RETIRED_AT): retired_at,
                (field_names::RETIRED_BY): retired_by,
                (field_names::RETIRE_REASON): retire_reason,
            }));
        }
        Ok(json!({
            "count": skills.len(),
            "skills": skills,
        }))
    }

    /// `GET /api/v1/skill/{id}` on PostgreSQL (`#2804`).
    ///
    /// # Errors
    /// Returns `StoreError::NotFound` if absent, `IntegrityFailed` on digest
    /// mismatch, or SQL error.
    pub async fn pg_skill_get(&self, skill_id: &str) -> StoreResult<Value> {
        let row = self.load_pg_skill_row(skill_id).await?;
        let body = verify_body_digest(&row)?;
        let version = self.compute_pg_skill_version(&row.id).await?;
        let res_rows = sqlx::query(
            "SELECT resource_path, resource_kind, digest \
             FROM skill_resources WHERE skill_id = $1 ORDER BY resource_path ASC",
        )
        .bind(&row.id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| super::to_store_err("list pg skill resources", e))?;
        let mut resources = Vec::with_capacity(res_rows.len());
        for rr in res_rows {
            let rp: String = rr
                .try_get(field_names::RESOURCE_PATH)
                .map_err(|e| super::to_store_err(field_names::RESOURCE_PATH, e))?;
            let rk: String = rr
                .try_get(COL_RESOURCE_KIND)
                .map_err(|e| super::to_store_err(COL_RESOURCE_KIND, e))?;
            let rd: Option<Vec<u8>> = rr
                .try_get("digest")
                .map_err(|e| super::to_store_err("resource digest", e))?;
            resources.push(json!({
                "path": rp,
                "kind": rk,
                "digest": rd.map(hex::encode),
            }));
        }
        let meta: Value = serde_json::from_str(&row.metadata_str).unwrap_or_else(|_| json!({}));
        Ok(json!({
            "id": row.id,
            "skill_id": row.id,
            "namespace": row.namespace,
            "name": row.name,
            (field_names::DESCRIPTION): row.description,
            "version": version,
            "body": body,
            "license": row.license,
            (field_names::COMPATIBILITY): row.compatibility,
            (field_names::ALLOWED_TOOLS): row.allowed_tools,
            "metadata": meta,
            "digest": hex::encode(&row.digest),
            (field_names::SIGNING_AGENT): row.signing_agent,
            "signed": row.signature.is_some(),
            (field_names::CREATED_AT): row.created_at,
            (field_names::SUPERSEDED_BY): row.superseded_by,
            "retired": row.retired_at.is_some(),
            (field_names::RETIRED_AT): row.retired_at,
            (field_names::RETIRED_BY): row.retired_by,
            (field_names::RETIRE_REASON): row.retire_reason,
            "resources": resources,
        }))
    }

    /// `GET /api/v1/skill/{id}/resource?path=...` on PostgreSQL (`#2804`).
    ///
    /// # Errors
    /// Returns `NotFound`, `InvalidInput`, `IntegrityFailed`, or SQL error.
    pub async fn pg_skill_resource(
        &self,
        skill_id: &str,
        resource_path: &str,
    ) -> StoreResult<Value> {
        validate_rel_resource_path(resource_path)?;
        let row = self.load_pg_skill_row(skill_id).await?;
        let _ = verify_body_digest(&row)?;
        let rr = sqlx::query(
            "SELECT resource_kind, content_blob, digest \
             FROM skill_resources WHERE skill_id = $1 AND resource_path = $2",
        )
        .bind(&row.id)
        .bind(resource_path)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| super::to_store_err("fetch pg skill resource", e))?
        .ok_or_else(|| StoreError::NotFound {
            id: format!("{skill_id}:{resource_path}"),
        })?;
        let kind: String = rr
            .try_get(COL_RESOURCE_KIND)
            .map_err(|e| super::to_store_err(COL_RESOURCE_KIND, e))?;
        let blob: Option<Vec<u8>> = rr
            .try_get(COL_CONTENT_BLOB)
            .map_err(|e| super::to_store_err(COL_CONTENT_BLOB, e))?;
        let stored_digest: Option<Vec<u8>> = rr
            .try_get("digest")
            .map_err(|e| super::to_store_err("resource digest", e))?;
        let blob = blob.ok_or_else(|| {
            invalid_input(format!(
                "resource '{resource_path}' is reference-only with no stored blob"
            ))
        })?;
        let raw = zstd_decompress_bounded(&blob)?;
        let actual = sha256_bytes(&raw);
        if let Some(ref exp) = stored_digest
            && exp != &actual
        {
            return Err(StoreError::IntegrityFailed {
                detail: format!("resource '{resource_path}' digest mismatch"),
            });
        }
        let (encoding, content) = match String::from_utf8(raw.clone()) {
            Ok(text) => ("utf-8", text),
            Err(_) => (
                "base64",
                base64::engine::general_purpose::STANDARD.encode(&raw),
            ),
        };
        Ok(json!({
            "skill_id": row.id,
            (field_names::RESOURCE_PATH): resource_path,
            (COL_RESOURCE_KIND): kind,
            "encoding": encoding,
            "content": content,
            "bytes": raw.len(),
            "digest": hex::encode(&actual),
        }))
    }

    /// `POST /api/v1/skill/{id}/export` on PostgreSQL (`#2804`).
    ///
    /// Loads skill + resource rows asynchronously, then offloads Zstd
    /// decompression, SHA-256 verification, export-jail canonicalization, and
    /// `O_NOFOLLOW` disk writes into `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    /// Propagates jail escape, not-found, integrity, or I/O errors.
    pub async fn pg_skill_export(
        &self,
        skill_id: &str,
        target_folder: &str,
        fallback_root: &Path,
    ) -> StoreResult<Value> {
        let row = self.load_pg_skill_row(skill_id).await?;
        let res_rows = sqlx::query(
            "SELECT resource_path, content_blob, digest \
             FROM skill_resources WHERE skill_id = $1 ORDER BY resource_path ASC",
        )
        .bind(&row.id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| super::to_store_err("fetch pg export resources", e))?;

        let mut resources = Vec::with_capacity(res_rows.len());
        for rr in res_rows {
            let rp: String = rr
                .try_get(field_names::RESOURCE_PATH)
                .map_err(|e| super::to_store_err(field_names::RESOURCE_PATH, e))?;
            let blob: Option<Vec<u8>> = rr
                .try_get(COL_CONTENT_BLOB)
                .map_err(|e| super::to_store_err(COL_CONTENT_BLOB, e))?;
            let exp: Option<Vec<u8>> = rr
                .try_get("digest")
                .map_err(|e| super::to_store_err("digest", e))?;
            resources.push((rp, blob, exp));
        }

        let skill_id_out = row.id.clone();
        let skill_name_out = row.name.clone();
        let target_owned = target_folder.to_string();
        let fallback_owned = fallback_root.to_path_buf();

        let (out_dir, written_files) = tokio::task::spawn_blocking(move || {
            export_skill_to_disk_blocking(&row, resources, &target_owned, &fallback_owned)
        })
        .await
        .map_err(|e| StoreError::IntegrityFailed {
            detail: format!("pg_skill_export blocking worker failed: {e}"),
        })??;

        Ok(json!({
            "exported": true,
            "skill_id": skill_id_out,
            "name": skill_name_out,
            "target_folder": out_dir.display().to_string(),
            "files": written_files,
        }))
    }

    /// `POST /api/v1/skill/{id}/promote` on PostgreSQL (`#2804`).
    ///
    /// L-1 (`#10765`, `#10806`): serializes the `skill_outcomes` / quarantine
    /// gate and the new skill row insertion inside ONE PostgreSQL transaction
    /// guarded by `pg_advisory_xact_lock` on `(namespace, name)` so a
    /// concurrent rollback/quarantine cannot race past the promotion gate.
    ///
    /// # Errors
    /// Returns `NotFound` if reflection is missing, `InvalidInput` if invalid
    /// or refused by the `skill_outcomes` / quarantine promotion gate, or SQL
    /// errors.
    #[allow(clippy::too_many_arguments)]
    pub async fn pg_skill_promote(
        &self,
        ctx: &CallerContext,
        reflection_id: &str,
        name: &str,
        description: &str,
        parameters_schema: Option<&Value>,
        kp: Option<&AgentKeypair>,
        caller: &str,
    ) -> StoreResult<Value> {
        self.gate_record_stop().await?;
        validate_skill_name(name)?;
        let mem = self.get(ctx, reflection_id).await?;
        let mut meta = json!({
            "promoted_from_reflection_id": mem.id,
            (field_names::REFLECTION_DEPTH): mem.reflection_depth,
            "promoted_by": caller,
        });
        if let Some(ps) = parameters_schema {
            meta[field_names::PARAMETERS_SCHEMA] = ps.clone();
        }
        let body = format!(
            "---\nname: {name}\ndescription: {description}\nsource_reflection_id: {}\n---\n\n# {}\n\n{}\n",
            mem.id, mem.title, mem.content
        );
        let reg_params = json!({
            "name": name,
            (field_names::DESCRIPTION): description,
            "namespace": mem.namespace,
            "body": body,
            "metadata": meta,
        });
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| super::to_store_err("begin pg_skill_promote tx", e))?;
        pg_acquire_skill_lifecycle_lock(&mut tx, &mem.namespace, name).await?;
        enforce_pg_skill_outcomes_promotion_gate_in_tx(&mut tx, &mem.namespace, name).await?;
        let (id, mut resp) = self
            .pg_skill_register_in_tx(&mut tx, &reg_params, kp, caller)
            .await?;
        tx.commit()
            .await
            .map_err(|e| super::to_store_err("commit pg_skill_promote tx", e))?;
        let version = self.compute_pg_skill_version(&id).await?;
        if let Some(obj) = resp.as_object_mut() {
            obj.insert("version".to_string(), json!(version));
            obj.insert("promoted_from".to_string(), json!(mem.id));
        }
        Ok(resp)
    }

    /// `POST /api/v1/skill/{id}/compose` on PostgreSQL (`#2804`).
    ///
    /// # Errors
    /// Returns `NotFound`, `IntegrityFailed`, or SQL error.
    pub async fn pg_skill_compose(
        &self,
        ctx: &CallerContext,
        skill_id: &str,
        budget_tokens: Option<u64>,
    ) -> StoreResult<Value> {
        let row = self.load_pg_skill_row(skill_id).await?;
        let body = verify_body_digest(&row)?;
        let meta: Value = serde_json::from_str(&row.metadata_str).unwrap_or_else(|_| json!({}));
        let mut namespaces: Vec<String> = meta
            .get(META_COMPOSES_WITH_REFLECTIONS)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if namespaces.is_empty() {
            namespaces.push(row.namespace.clone());
        }
        let budget = usize::try_from(budget_tokens.unwrap_or(4096)).unwrap_or(4096);
        let mut used_tokens = body.len() / 4;
        let mut reflections = Vec::new();
        for ns in &namespaces {
            let mut filter = ai_memory_sal::Filter::default();
            filter.namespace = Some(ns.clone());
            filter.limit = 50;
            let mems = self.list(ctx, &filter).await?;
            for m in mems {
                if m.reflection_depth <= 0 {
                    continue;
                }
                let est = (m.content.len() / 4).max(1);
                if used_tokens + est > budget {
                    continue;
                }
                used_tokens += est;
                reflections.push(json!({
                    "id": m.id,
                    "namespace": m.namespace,
                    "title": m.title,
                    "content": m.content,
                    (field_names::REFLECTION_DEPTH): m.reflection_depth,
                    "access_count": m.access_count,
                }));
            }
        }
        Ok(json!({
            "skill_id": row.id,
            "name": row.name,
            "namespace": row.namespace,
            "body": body,
            (FIELD_REFLECTIONS): reflections,
            "reflection_count": reflections.len(),
            "estimated_tokens": used_tokens,
            "budget_tokens": budget,
        }))
    }

    /// `POST /api/v1/skill/{id}/retire` on PostgreSQL (`#2804`).
    ///
    /// # Errors
    /// Returns `NotFound`, record-stop refusal, or SQL error.
    pub async fn pg_skill_retire(
        &self,
        skill_id: &str,
        unretire: bool,
        reason: Option<&str>,
        namespace: Option<&str>,
        name: Option<&str>,
        caller: &str,
    ) -> StoreResult<Value> {
        self.gate_record_stop().await?;
        let target = self.load_pg_skill_row(skill_id).await?;
        let eff_ns = namespace.unwrap_or(&target.namespace);
        let eff_name = name.unwrap_or(&target.name);
        let now_secs = chrono::Utc::now().timestamp();
        let affected = if unretire {
            sqlx::query(
                "UPDATE skills SET retired_at = NULL, retired_by = NULL, retire_reason = NULL \
                 WHERE namespace = $1 AND name = $2 AND retired_at IS NOT NULL",
            )
            .bind(eff_ns)
            .bind(eff_name)
            .execute(&self.pool)
            .await
            .map_err(|e| super::to_store_err("unretire pg skill", e))?
            .rows_affected()
        } else {
            sqlx::query(
                "UPDATE skills SET retired_at = $1, retired_by = $2, retire_reason = $3 \
                 WHERE namespace = $4 AND name = $5 AND retired_at IS NULL",
            )
            .bind(now_secs)
            .bind(caller)
            .bind(reason)
            .bind(eff_ns)
            .bind(eff_name)
            .execute(&self.pool)
            .await
            .map_err(|e| super::to_store_err("retire pg skill", e))?
            .rows_affected()
        };
        Ok(json!({
            "skill_id": target.id,
            "namespace": eff_ns,
            "name": eff_name,
            "action": if unretire { "unretired" } else { "retired" },
            "retired": !unretire,
            "affected": affected,
            (field_names::RETIRED_BY): if unretire { Value::Null } else { json!(caller) },
            "reason": reason,
        }))
    }

    /// `DELETE /api/v1/skill/{id}` on PostgreSQL (`#2804`).
    ///
    /// # Errors
    /// Returns `NotFound`, `InvalidInput` when active skill lacks `force: true`,
    /// record-stop refusal, or SQL error.
    pub async fn pg_skill_delete(
        &self,
        skill_id: &str,
        force: bool,
        caller: &str,
    ) -> StoreResult<Value> {
        self.gate_record_stop().await?;
        let target = self.load_pg_skill_row(skill_id).await?;
        if target.retired_at.is_none() && !force {
            return Err(invalid_input(format!(
                "skill {} is not retired; retire first or pass force=true",
                target.id
            )));
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| super::to_store_err("begin pg_skill_delete tx", e))?;
        // Clear self-referencing superseded_by / rollback_of pointers in the
        // lineage before deleting rows so FK constraints never trip.
        sqlx::query(
            "UPDATE skills SET superseded_by = NULL, rollback_of = NULL \
             WHERE namespace = $1 AND name = $2",
        )
        .bind(&target.namespace)
        .bind(&target.name)
        .execute(&mut *tx)
        .await
        .map_err(|e| super::to_store_err("clear pg skill lineage refs", e))?;
        let deleted = sqlx::query("DELETE FROM skills WHERE namespace = $1 AND name = $2")
            .bind(&target.namespace)
            .bind(&target.name)
            .execute(&mut *tx)
            .await
            .map_err(|e| super::to_store_err("delete pg skill lineage", e))?
            .rows_affected();
        tx.commit()
            .await
            .map_err(|e| super::to_store_err("commit pg_skill_delete", e))?;
        Ok(json!({
            "deleted": true,
            "skill_id": target.id,
            "namespace": target.namespace,
            "name": target.name,
            "purged_versions": deleted,
            "deleted_by": caller,
        }))
    }
}

/// L-1 (`#10765`, `#10806`): transaction-scoped advisory lock per skill
/// `(namespace, name)` serializing `pg_skill_register`, `pg_skill_promote`,
/// and `append_skill_rollback_v3` so rollback/quarantine and promotion checks
/// never race across separate transactions.
pub(super) async fn pg_acquire_skill_lifecycle_lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    namespace: &str,
    name: &str,
) -> StoreResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('skill_lifecycle:' || $1 || '/' || $2))")
        .bind(namespace)
        .bind(name)
        .execute(&mut **tx)
        .await
        .map_err(|e| super::to_store_err("acquire pg skill lifecycle lock", e))?;
    Ok(())
}

impl super::PostgresStore {
    /// Insert a skill revision inside an open PostgreSQL transaction while holding
    /// the per-`(namespace, name)` advisory lifecycle lock (`L-1`, `#2804`).
    async fn pg_skill_register_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        params: &Value,
        kp: Option<&AgentKeypair>,
        caller: &str,
    ) -> StoreResult<(String, Value)> {
        self.gate_record_stop_on(tx).await?;
        let (name_owned, description, inline_ns, body_owned) =
            if let Some(inline) = params.get(PARAM_INLINE_SKILL).and_then(Value::as_str) {
                parse_inline_skill_doc(inline)?
            } else {
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid_input("name is required"))?
                    .to_string();
                let description = params
                    .get(field_names::DESCRIPTION)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let body = params
                    .get("body")
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid_input("body is required"))?
                    .to_string();
                (name, description, None, body)
            };
        let name = name_owned.as_str();
        let body = body_owned.as_str();
        validate_skill_name(name)?;
        if body.trim().is_empty() {
            return Err(invalid_input("body must not be empty"));
        }
        let namespace = params
            .get("namespace")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(inline_ns)
            .unwrap_or_else(|| "default".to_string());
        let license = params
            .get("license")
            .and_then(Value::as_str)
            .map(str::to_string);
        let compatibility = params
            .get(field_names::COMPATIBILITY)
            .and_then(Value::as_str)
            .map(str::to_string);
        let allowed_tools = params.get(field_names::ALLOWED_TOOLS).map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
        let metadata_val = params.get("metadata").cloned().unwrap_or_else(|| json!({}));
        let metadata_str = serde_json::to_string(&metadata_val)
            .map_err(|e| invalid_input(format!("invalid metadata JSON: {e}")))?;

        let raw_bytes = body.as_bytes();
        let digest = sha256_bytes(raw_bytes);
        let body_blob = zstd_compress(raw_bytes)?;
        let (signature, signing_agent) = match kp {
            Some(k) if k.can_sign() => {
                let sig = k
                    .private
                    .as_ref()
                    .map(|sk| sk.sign(&digest).to_bytes().to_vec());
                (sig, Some(k.agent_id.clone()))
            }
            _ => (None, Some(caller.to_string())),
        };

        let mut resources: Vec<(String, String, Vec<u8>, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        if let Some(arr) = params.get("resources").and_then(Value::as_array) {
            for item in arr {
                let path = item
                    .get("path")
                    .or_else(|| item.get(field_names::RESOURCE_PATH))
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid_input("resource path is required"))?;
                validate_rel_resource_path(path)?;
                let kind = item
                    .get("kind")
                    .or_else(|| item.get(COL_RESOURCE_KIND))
                    .and_then(Value::as_str)
                    .unwrap_or("asset")
                    .to_string();
                let content = item
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .as_bytes();
                let res_digest = sha256_bytes(content);
                let res_blob = zstd_compress(content)?;
                let res_sig = kp
                    .and_then(|k| k.private.as_ref())
                    .map(|sk| sk.sign(&res_digest).to_bytes().to_vec());
                resources.push((path.to_string(), kind, res_blob, res_digest, res_sig));
            }
        }

        pg_acquire_skill_lifecycle_lock(tx, &namespace, name).await?;

        let id = Uuid::new_v4().to_string();
        let now_secs = chrono::Utc::now().timestamp();

        let prior_head: Option<String> = sqlx::query_scalar(
            "SELECT id FROM skills WHERE namespace = $1 AND name = $2 AND superseded_by IS NULL \
             ORDER BY created_at DESC LIMIT 1 FOR UPDATE",
        )
        .bind(&namespace)
        .bind(name)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| super::to_store_err("query prior skill head", e))?;

        sqlx::query(
            "INSERT INTO skills \
                (id, namespace, name, description, license, compatibility, allowed_tools, \
                 metadata, body_blob, digest, signature, signing_agent, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(&id)
        .bind(&namespace)
        .bind(name)
        .bind(&description)
        .bind(&license)
        .bind(&compatibility)
        .bind(&allowed_tools)
        .bind(&metadata_str)
        .bind(&body_blob)
        .bind(&digest)
        .bind(&signature)
        .bind(&signing_agent)
        .bind(now_secs)
        .execute(&mut **tx)
        .await
        .map_err(|e| super::to_store_err("insert pg skill", e))?;

        if let Some(ref prev_id) = prior_head {
            sqlx::query("UPDATE skills SET superseded_by = $1 WHERE id = $2")
                .bind(&id)
                .bind(prev_id)
                .execute(&mut **tx)
                .await
                .map_err(|e| super::to_store_err("supersede prior pg skill", e))?;
        }

        for (rpath, rkind, rblob, rdig, rsig) in &resources {
            sqlx::query(
                "INSERT INTO skill_resources \
                    (skill_id, resource_path, resource_kind, content_blob, digest, signature) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&id)
            .bind(rpath)
            .bind(rkind)
            .bind(rblob)
            .bind(rdig)
            .bind(rsig)
            .execute(&mut **tx)
            .await
            .map_err(|e| super::to_store_err("insert pg skill_resource", e))?;
        }

        let resp = json!({
            "id": id,
            "skill_id": id,
            "namespace": namespace,
            "name": name,
            (field_names::DESCRIPTION): description,
            "digest": hex::encode(&digest),
            (field_names::SIGNING_AGENT): signing_agent,
            "signed": signature.is_some(),
            (FIELD_SUPERSEDES): prior_head,
            "resource_count": resources.len(),
            (field_names::CREATED_AT): now_secs,
        });
        Ok((id, resp))
    }
}

/// H-8 / L-1 (`#10765`, `#10806`, `#2804`) — PostgreSQL parity gate mirroring
/// SQLite `enforce_skill_outcomes_promotion_gate`, executed inside the
/// promotion transaction under `pg_advisory_xact_lock` + `FOR UPDATE` so a
/// concurrent rollback quarantine cannot race past the check.
async fn enforce_pg_skill_outcomes_promotion_gate_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    namespace: &str,
    skill_name: &str,
) -> StoreResult<()> {
    let head = sqlx::query(
        "SELECT id, quarantined_until \
         FROM skills \
         WHERE namespace = $1 AND name = $2 AND superseded_by IS NULL \
         ORDER BY created_at DESC, id DESC \
         LIMIT 1 FOR UPDATE",
    )
    .bind(namespace)
    .bind(skill_name)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| super::to_store_err("check pg skill head for promotion gate", e))?;

    let Some(head_row) = head else {
        return Ok(());
    };
    let head_id: String = head_row
        .try_get("id")
        .map_err(|e| super::to_store_err("read pg skill head id", e))?;
    let quarantined_until_opt: Option<i64> = head_row
        .try_get("quarantined_until")
        .map_err(|e| super::to_store_err("read pg skill quarantined_until", e))?;

    if let Some(q_until) = quarantined_until_opt.and_then(|v| u64::try_from(v).ok()) {
        let now = server_now_epoch_secs();
        if now < q_until {
            return Err(invalid_input(format!(
                "skill '{namespace}/{skill_name}' (head '{head_id}') is in active rollback \
                 quarantine until epoch {q_until}; promotion refused by skill_outcomes gate"
            )));
        }
    }

    let outcome_rows = sqlx::query(
        "SELECT verifier_kind, model_family, verifier_pubkey, family_attested, \
                pass, score_delta_fixed \
         FROM skill_outcomes \
         WHERE skill_id = $1 \
         ORDER BY created_at ASC, id ASC",
    )
    .bind(&head_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| super::to_store_err("query pg skill_outcomes for promotion gate", e))?;

    if outcome_rows.is_empty() {
        return Ok(());
    }

    let mut samples = Vec::with_capacity(outcome_rows.len());
    for row in outcome_rows {
        let vk_i16: i16 = row
            .try_get(0)
            .map_err(|e| super::to_store_err(ERR_READ_VERIFIER_KIND, e))?;
        let vk_byte = u8::try_from(vk_i16).map_err(|_| StoreError::IntegrityFailed {
            detail: format!("skill_outcomes.verifier_kind out of range: {vk_i16}"),
        })?;
        let verifier_kind =
            VerifierKind::from_byte(vk_byte).map_err(|e| StoreError::IntegrityFailed {
                detail: format!("invalid skill_outcomes.verifier_kind: {e}"),
            })?;
        let model_family: Option<String> = row
            .try_get(1)
            .map_err(|e| super::to_store_err("read model_family", e))?;
        let verifier_pubkey: Vec<u8> = row
            .try_get(2)
            .map_err(|e| super::to_store_err("read verifier_pubkey", e))?;
        let family_attested: bool = row
            .try_get::<i16, _>(3)
            .map_err(|e| super::to_store_err("read family_attested", e))?
            != 0;
        let pass: bool = row
            .try_get::<i16, _>(4)
            .map_err(|e| super::to_store_err("read pass", e))?
            != 0;
        let score_delta_fixed: i64 = row
            .try_get(5)
            .map_err(|e| super::to_store_err("read score_delta_fixed", e))?;
        samples.push(SkillOutcomeSample {
            verifier_kind,
            model_family,
            verifier_pubkey,
            family_attested,
            pass,
            score_delta_fixed,
        });
    }

    let profile =
        QuorumProfile::for_deployment(ai_memory_security::security_profile::is_asi_hard(), false);
    let folded = fold_skill_outcomes(&samples, profile, DEFAULT_DELTA_CLAMP_FIXED);
    if folded.independent_count > 0
        && (folded.negative_count.saturating_mul(2) > folded.independent_count
            || folded.net_delta_fixed < 0)
    {
        return Err(invalid_input(format!(
            "skill '{namespace}/{skill_name}' blocked from reflection promotion by \
             skill_outcomes gate: independent_count={}, negative_count={}, \
             net_delta_fixed={}",
            folded.independent_count, folded.negative_count, folded.net_delta_fixed,
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_skill_row(body: &[u8], digest: Vec<u8>) -> PgSkillRow {
        PgSkillRow {
            id: "sk-unit-1".to_string(),
            namespace: "default".to_string(),
            name: "unit-skill".to_string(),
            description: "desc".to_string(),
            license: None,
            compatibility: None,
            allowed_tools: None,
            metadata_str: "{}".to_string(),
            body_blob: zstd_compress(body).expect("compress"),
            digest,
            signature: None,
            signing_agent: None,
            created_at: 100,
            superseded_by: None,
            retired_at: None,
            retired_by: None,
            retire_reason: None,
        }
    }

    #[test]
    fn zstd_digest_and_validators_cover_happy_and_error_paths() {
        let raw = b"skill markdown payload";
        let comp = zstd_compress(raw).expect("compress");
        assert_eq!(zstd_decompress_bounded(&comp).expect("decompress"), raw);
        assert!(zstd_decompress_bounded(b"not-valid-zstd").is_err());

        // Oversize decompression bomb rejected at MAX_DECOMPRESSED_BYTES.
        let huge = vec![b'a'; MAX_DECOMPRESSED_BYTES + 16];
        let huge_comp = zstd_compress(&huge).expect("compress huge");
        assert!(zstd_decompress_bounded(&huge_comp).is_err());

        let ok_row = sample_skill_row(raw, sha256_bytes(raw));
        assert_eq!(
            verify_body_digest(&ok_row).expect("verify ok"),
            "skill markdown payload"
        );

        let bad_digest_row = sample_skill_row(raw, vec![0u8; 32]);
        assert!(matches!(
            verify_body_digest(&bad_digest_row),
            Err(StoreError::IntegrityFailed { .. })
        ));

        let bad_utf8 = &[0xffu8, 0xfeu8, 0xfdu8];
        let bad_utf8_row = sample_skill_row(bad_utf8, sha256_bytes(bad_utf8));
        assert!(matches!(
            verify_body_digest(&bad_utf8_row),
            Err(StoreError::InvalidInput { .. })
        ));

        // Resource path validator.
        assert!(validate_rel_resource_path("scripts/run.py").is_ok());
        assert!(validate_rel_resource_path("").is_err());
        assert!(validate_rel_resource_path("   ").is_err());
        assert!(validate_rel_resource_path("/etc/passwd").is_err());
        assert!(validate_rel_resource_path("../escape.txt").is_err());
        assert!(validate_rel_resource_path("./dot.txt").is_err());

        // Skill name validator.
        assert!(validate_skill_name("valid_skill-1.0").is_ok());
        assert!(validate_skill_name("").is_err());
        assert!(validate_skill_name(&"a".repeat(129)).is_err());
        assert!(validate_skill_name("bad name/slash").is_err());
    }

    #[test]
    fn parse_inline_skill_doc_covers_lf_crlf_and_errors() {
        let lf =
            "---\nname: \"my-skill\"\ndescription: 'A desc'\nnamespace: team-a\n---\n# Body\nHello";
        let (n, d, ns, body) = parse_inline_skill_doc(lf).expect("lf parse");
        assert_eq!(n, "my-skill");
        assert_eq!(d, "A desc");
        assert_eq!(ns.as_deref(), Some("team-a"));
        assert_eq!(body, "# Body\nHello");

        let crlf = "---\r\nname: crlf-skill\r\nnamespace: \r\n---\r\nBody text\r\n";
        let (n2, d2, ns2, body2) = parse_inline_skill_doc(crlf).expect("crlf parse");
        assert_eq!(n2, "crlf-skill");
        assert_eq!(d2, "");
        assert!(ns2.is_none());
        assert_eq!(body2, "Body text");

        assert!(parse_inline_skill_doc("no frontmatter").is_err());
        assert!(parse_inline_skill_doc("---\nname: unclosed\n").is_err());
        assert!(parse_inline_skill_doc("---\ndescription: noname\n---\nbody").is_err());
        assert!(parse_inline_skill_doc("---\nname: emptybody\n---\n   ").is_err());
    }

    #[test]
    fn export_jail_and_write_no_symlink_enforce_containment() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("skills-export");

        // Relative nested creation + CurDir + idempotent reuse.
        let out = resolve_export_jail("./nested/sub", &root).expect("resolve relative");
        assert!(out.is_dir());
        let out_again = resolve_export_jail("nested/sub", &root).expect("reuse existing");
        assert_eq!(out, out_again);

        // Absolute path inside canon_root and via jail_root accepted.
        let abs_ok = out.join("deep");
        let abs_res =
            resolve_export_jail(abs_ok.to_str().expect("utf8"), &root).expect("abs inside jail");
        assert!(abs_res.starts_with(std::fs::canonicalize(&root).expect("canon")));

        // Traversal and outside-root absolute escapes refused.
        assert!(resolve_export_jail("../outside", &root).is_err());
        assert!(resolve_export_jail("/etc/ai-memory-nope", &root).is_err());

        // File-not-dir collision refused.
        let blocker = out.join("not-a-dir");
        ai_memory_core::log_paths::write_file_replacing_nofollow(&blocker, b"x")
            .expect("write file");
        assert!(resolve_export_jail("nested/sub/not-a-dir/child", &root).is_err());

        // Symlink component inside jail refused on Unix.
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().expect("outside");
            let sym = out.join("sym-escape");
            std::os::unix::fs::symlink(outside.path(), &sym).expect("symlink");
            assert!(resolve_export_jail("nested/sub/sym-escape/pwn", &root).is_err());

            // Absolute path through a symlinked parent resolving inside canon_root works.
            let root_alias = tmp.path().join("root-link");
            std::os::unix::fs::symlink(&root, &root_alias).expect("alias symlink");
            let via_alias = root_alias.join("via-alias-sub");
            let aliased = resolve_export_jail(via_alias.to_str().expect("utf8"), &root)
                .expect("aliased abs inside canon_root");
            assert!(aliased.ends_with("via-alias-sub"));

            // write_export_file_no_symlink refuses symlink parent and symlink leaf.
            let sym_leaf = out.join("SKILL.md");
            std::os::unix::fs::symlink(outside.path().join("target.md"), &sym_leaf)
                .expect("leaf symlink");
            assert!(write_export_file_no_symlink(&out, &sym_leaf, b"nope").is_err());
            assert!(
                write_export_file_no_symlink(&out, &sym.join("inner/SKILL.md"), b"nope").is_err()
            );
        }

        // Happy-path nested resource write + escape refusal.
        let ok_file = out.join("resources/sub/helper.txt");
        write_export_file_no_symlink(&out, &ok_file, b"hello resource").expect("write ok");
        assert_eq!(std::fs::read(&ok_file).expect("read"), b"hello resource");
        assert!(write_export_file_no_symlink(&out, &tmp.path().join("escape.txt"), b"x").is_err());
    }

    #[test]
    fn pg_skill_list_sql_uses_single_recursive_cte_and_omits_body_blob() {
        assert!(SQL_PG_SKILL_LIST.contains("WITH RECURSIVE heads AS"));
        assert!(SQL_PG_SKILL_LIST.contains("lineage AS"));
        assert!(SQL_PG_SKILL_LIST.contains("NOT (s.id = ANY(l.visited))"));
        assert!(SQL_PG_SKILL_LIST.contains("strpos(lower("));
        assert!(SQL_PG_SKILL_LIST.contains("COALESCE(v.version, 1::BIGINT) AS version"));
        assert!(
            !SQL_PG_SKILL_LIST.contains("body_blob"),
            "metadata-only skill list must not fetch body_blob"
        );
    }

    #[test]
    fn export_skill_to_disk_blocking_verifies_digests_and_writes_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("export-root");
        let body = b"# Skill Body\nHello world";
        let row = sample_skill_row(body, sha256_bytes(body));

        let res_bytes = b"echo ok\n";
        let res_blob = zstd_compress(res_bytes).expect("compress res");
        let res_dig = sha256_bytes(res_bytes);

        let (out_dir, files) = export_skill_to_disk_blocking(
            &row,
            vec![
                (
                    "scripts/run.sh".to_string(),
                    Some(res_blob.clone()),
                    Some(res_dig),
                ),
                ("docs/ref-only.md".to_string(), None, None),
            ],
            "my-skill-export",
            &root,
        )
        .expect("blocking export ok");

        assert_eq!(files, vec!["SKILL.md", "resources/scripts/run.sh"]);
        assert_eq!(
            std::fs::read(out_dir.join("SKILL.md")).expect("read md"),
            body
        );
        assert_eq!(
            std::fs::read(out_dir.join("resources/scripts/run.sh")).expect("read res"),
            res_bytes
        );

        // Tampered resource digest fails closed.
        let err = export_skill_to_disk_blocking(
            &row,
            vec![(
                "scripts/bad.sh".to_string(),
                Some(res_blob),
                Some(vec![0u8; 32]),
            )],
            "my-skill-export-bad",
            &root,
        )
        .expect_err("tampered resource digest must fail");
        assert!(matches!(err, StoreError::IntegrityFailed { .. }));
    }
}
