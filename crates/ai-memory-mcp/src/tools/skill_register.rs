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

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::identity::keypair::AgentKeypair;
use crate::identity::object_owner::{MutationPrincipal, stamp_owner};
use crate::models::field_names;
use crate::parsing::skill_md;

pub(super) use super::skill_integrity::resource_digest;

#[path = "skill_register/core.rs"]
mod core;
#[path = "skill_register/import_jail.rs"]
mod import_jail;

pub(super) use core::{
    RegisterCoreError, RegisterResult, SupersedeGuard, compute_skill_version, register_core,
    register_core_with_precommit, validate_parameters_schema,
};
use import_jail::{ImportBudget, collect_resources, reject_symlink_escape};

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
    crate::error_text::mcp_foreign_err("skill register", e)
}

/// #8832 — the shared register body. `principal` is the authenticated caller
/// context (HTTP: the admin-gated header principal; MCP and CLI: the process
/// identity), never a request field or the skill body; a caller-supplied
/// `_visibility` binding is accepted only when it is exactly the binding
/// promote stamps for it ([`super::skill_integrity::check_register_metadata`]).
///
/// # Errors
/// A [`crate::errors::refusal`] whose `Display` is the caller-facing text.
pub fn handle_skill_register_as(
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
    let (skill_md_text, mut resource_files): (String, Vec<(String, String, Vec<u8>)>) =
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
                    target: crate::error_text::TRACE_TARGET,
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
    let mut manifest = skill_md::parse(&skill_md_text).map_err(refusal)?;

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
    if let Some(schema) = parameters_schema
        && let Value::Object(ref mut map) = metadata
    {
        map.insert(field_names::PARAMETERS_SCHEMA.to_string(), schema.clone());
    }
    // STD2-P1-6 (#10830) — screen all caller-supplied skill fields (metadata,
    // frontmatter text, markdown body, and resource payloads) BEFORE digest
    // computation and signing so Refuse rejects credentials and Redact persists
    // + signs the redacted bytes with an intact digest.
    crate::secret_screen::screen_text_field_for_caller(&mut manifest.name)
        .map_err(|r| refusal(r.to_string()))?;
    crate::secret_screen::screen_text_field_for_caller(&mut manifest.description)
        .map_err(|r| refusal(r.to_string()))?;
    if let Some(ref mut lic) = manifest.license {
        crate::secret_screen::screen_text_field_for_caller(lic)
            .map_err(|r| refusal(r.to_string()))?;
    }
    if let Some(ref mut compat) = manifest.compatibility {
        crate::secret_screen::screen_text_field_for_caller(compat)
            .map_err(|r| refusal(r.to_string()))?;
    }
    for tool in &mut manifest.allowed_tools {
        crate::secret_screen::screen_text_field_for_caller(tool)
            .map_err(|r| refusal(r.to_string()))?;
    }
    crate::secret_screen::screen_text_field_for_caller(&mut manifest.body)
        .map_err(|r| refusal(r.to_string()))?;
    crate::secret_screen::screen_json_field_for_caller(&mut metadata)
        .map_err(|r| refusal(r.to_string()))?;
    for (rel_path, _, content) in &mut resource_files {
        let screening_active =
            crate::secret_screen::screen_mode() != crate::secret_screen::SecretScreenMode::Off;
        if screening_active
            && let crate::secret_screen::ScreenOutcome::Hit { kinds, .. } =
                crate::secret_screen::screen(rel_path)
        {
            return Err(refusal(
                crate::secret_screen::SecretRefusal { kinds }.to_string(),
            ));
        }
        if let Ok(text) = std::str::from_utf8(content) {
            let mut owned = text.to_string();
            crate::secret_screen::screen_text_field_for_caller(&mut owned)
                .map_err(|r| refusal(r.to_string()))?;
            if owned.as_bytes() != content.as_slice() {
                *content = owned.into_bytes();
            }
        } else if screening_active {
            // Non-UTF-8 binary resources cannot be losslessly redacted in place:
            // fail closed under BOTH Refuse and Redact modes when a credential
            // pattern is detected in the lossy view.
            let lossy = String::from_utf8_lossy(content);
            if let crate::secret_screen::ScreenOutcome::Hit { kinds, .. } =
                crate::secret_screen::screen(&lossy)
            {
                return Err(refusal(
                    crate::secret_screen::SecretRefusal { kinds }.to_string(),
                ));
            }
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
                target: crate::error_text::TRACE_TARGET,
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
                target: crate::error_text::TRACE_TARGET,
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

// ---------------------------------------------------------------------------
// hex helper (inline — avoids adding hex dep)
// ---------------------------------------------------------------------------

mod hex {
    pub(super) fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

// --- D1.5 (#986): per-tool McpTool impl for memory_skill_register ---

use crate::tool_schema::McpTool;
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
        crate::tool_schema::tool_names::MEMORY_SKILL_REGISTER
    }
    fn description() -> &'static str {
        "Register an agentskills.io SKILL.md from a folder or inline text."
    }
    fn docs() -> &'static str {
        "L1-5: Ed25519-attested skill registration with version chaining. Re-register same (name, namespace) supersedes prior row."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<SkillRegisterRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Other.name()
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn open_db() -> (rusqlite::Connection, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("test.db");
        let conn = crate::db::open(&path).expect("db::open");
        (conn, dir)
    }

    fn minimal_skill_md(name: &str) -> String {
        format!("---\nnamespace: testns\nname: {name}\ndescription: A demo skill.\n---\n\nBody.\n")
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
            paths.contains(&"a/f1.txt"),
            "expected exact path 'a/f1.txt'; got {paths:?}"
        );
        assert!(
            paths.contains(&"b/c/f2.txt"),
            "expected exact path 'b/c/f2.txt'; got {paths:?}"
        );
        assert!(
            paths.iter().all(|p| !p.contains('\\')),
            "no resource path may contain a backslash (wire format is \
             forward-slash-only); got {paths:?}"
        );
    }
}

#[cfg(test)]
#[path = "skill_register/tests_jail_3762.rs"]
mod tests_jail_3762;

#[cfg(test)]
#[path = "skill_register/tests_register.rs"]
mod tests_register;
