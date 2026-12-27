// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_skill_export` handler (L1-5 Agent Skills substrate).
//!
//! Writes a skill back to a `target_folder` as a round-trip-compatible
//! SKILL.md file (plus any attached resource files under `resources/`).
//! Re-registering the exported folder via `memory_skill_register` produces
//! the **identical SHA-256 digest** — the round-trip guarantee. A promoted
//! skill keeps its `_visibility` binding, so the guarantee holds for the
//! principal that promoted it; register refuses any other principal (#8832).
//!
//! A `signed_events` row is appended for the export action (Bucket 1
//! attestation).
//!
//! # Confinement (#3357)
//!
//! `memory_skill_export` is an UNPRIVILEGED MCP tool, so the caller-supplied
//! `target_folder` is CONFINED to an export root before any filesystem I/O —
//! see [`SKILLS_EXPORT_ROOT_ENV`] and `confine_export_target`. This is the
//! write-side twin of the #1923 skills-IMPORT jail in
//! `src/mcp/tools/skill_register.rs`; without it the tool is an
//! arbitrary-directory create+write primitive on the host.
//!
//! The root is [`SKILLS_EXPORT_ROOT_ENV`] when the operator sets one, else
//! [`DEFAULT_EXPORT_DIR_NAME`] beside the resolved store (`<db parent>/`
//! `skills-export`), created `0o700` on first export. It is deliberately NOT
//! the process working directory: a daemon's CWD is arbitrary — frequently `/`
//! or `$HOME` — which is not a jail.

use crate::models::field_names;
use crate::param_names;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::{Value, json};
use uuid::Uuid;

use super::skill_read_text::SkillReadClass;
use crate::error_text::TRACE_TARGET;
use crate::errors::msg::{SkillsJail, skills_io_kind, skills_root_label};
use crate::identity::keypair::AgentKeypair;
use crate::signed_events::{SignedEvent, append_signed_event, payload_hash};

// Exact operator-log messages (single-line tracing calls avoid llvm-cov's 0-hit macro-arg lines).
const M_READ: &str = "skill export: read failure (sanitized for the caller, #1261)";
const M_ROOT_RES: &str = "cannot resolve the skills-export root";
const M_ROOT_DIR: &str = "the skills-export root is not a directory";
const M_FM: &str = "skill export: stored metadata is not YAML-representable";
const M_GOV_MD: &str = "skill export: governance refused the SKILL.md write";
const M_MKDIR: &str = "cannot create the export target directory";
const M_TGT_RES: &str = "cannot resolve the export target after creation";
const M_ESCAPE: &str = "path-escape refused after creation (resolved target outside the jail)";
const M_MD_W: &str = "cannot write the exported SKILL.md";
const M_RP_BAD: &str = "skill export: refused a stored resource with an unsafe path";
const M_RP_ESC: &str = "skill export: a stored resource path escapes the resources root";
const M_GOV_R: &str = "skill export: governance refused a resource write";
const M_RES_DIR: &str = "cannot create the export resource directory";
const M_RES_W: &str = "cannot write the exported resource";

/// #3357 — env naming the operator-configured skills-EXPORT jail root.
///
/// `memory_skill_export` is an UNPRIVILEGED MCP tool that writes `SKILL.md`
/// (plus a `resources/` subtree) under a caller-supplied `target_folder`.
/// Pre-#3357 that path was used verbatim — `create_dir_all` + `write` on
/// whatever the caller named — so any co-located agent held an
/// arbitrary-directory *creation and write* primitive on the host: a relative
/// `../../` escape left the working root, and an absolute `/etc/...` was
/// stopped only by filesystem permissions (`EACCES`), not by any guard of
/// ours. The register side got its jail in #1923
/// (`AI_MEMORY_SKILLS_IMPORT_ROOT`, in `src/mcp/tools/skill_register.rs`);
/// this is the write-side twin.
///
/// When set, this names the jail root and every export target MUST canonically
/// resolve INSIDE it, or the export is refused BEFORE any I/O. An operator root
/// is never CREATED for you — it must already exist, so an env typo refuses
/// rather than silently minting a jail somewhere nobody meant.
///
/// Unset, the root is [`DEFAULT_EXPORT_DIR_NAME`] beside the resolved store
/// (see [`resolve_export_root`]). The process working directory is
/// deliberately NOT the fallback: a daemon's CWD is arbitrary — frequently
/// `/` or `$HOME` — which is not a jail.
pub const SKILLS_EXPORT_ROOT_ENV: &str = "AI_MEMORY_SKILLS_EXPORT_ROOT";

/// #3357 — directory name of the DEFAULT export root, created beside the
/// resolved store (the parent of the db path this process opened).
///
/// Anchoring on the store — not the process working directory — is what makes
/// the default a real jail: the store directory is chosen by the operator who
/// launched the process, is already writable by it, and travels with the
/// deployment, whereas CWD is whatever the supervisor happened to leave.
pub const DEFAULT_EXPORT_DIR_NAME: &str = "skills-export";

#[path = "skill_export/frontmatter.rs"]
mod frontmatter;
#[path = "skill_export/jail.rs"]
mod jail;

use self::frontmatter::{FrontmatterFields, build_frontmatter_yaml as build_frontmatter_yaml_with};
#[cfg(all(test, unix))]
use self::jail::EXPORT_ROOT_MODE;
#[cfg(test)]
use self::jail::IN_MEMORY_DB;

/// #3357 — resolve the export jail root, fail-closed.
///
/// Delegates to [`jail::resolve_export_root`] with [`SKILLS_EXPORT_ROOT_ENV`]
/// and [`DEFAULT_EXPORT_DIR_NAME`].
///
/// # Errors
/// See [`jail::resolve_export_root`].
fn resolve_export_root(configured_root: Option<&str>, db_path: &Path) -> Result<PathBuf, String> {
    jail::resolve_export_root(
        configured_root,
        db_path,
        SKILLS_EXPORT_ROOT_ENV,
        DEFAULT_EXPORT_DIR_NAME,
    )
}

/// #3357 — confine a caller-supplied `target_folder` to `root`, fail-closed
/// and BEFORE any filesystem mutation.
///
/// Delegates to [`jail::confine_export_target`] with [`SKILLS_EXPORT_ROOT_ENV`].
///
/// # Errors
/// See [`jail::confine_export_target`].
fn confine_export_target(target_str: &str, root: &Path) -> Result<PathBuf, String> {
    jail::confine_export_target(target_str, root, SKILLS_EXPORT_ROOT_ENV)
}

/// #3357 — re-assert containment AFTER `create_dir_all(&target)` so a
/// symlink swap between pre-flight check and `SKILL.md` write fails closed.
fn verify_post_create_target(
    target_str: &str,
    target: &Path,
    export_root: &Path,
) -> Result<PathBuf, SkillExportFailure> {
    // #3762 — bind the raw io::Result first, so `?` below propagates only the mapped error.
    let raw_target = std::fs::canonicalize(target);
    let target = raw_target.map_err(|e| {
        let requested = target_str;
        tracing::error!(target: TRACE_TARGET, requested, error = %e, "{M_TGT_RES}");
        let kind = skills_io_kind(e.kind());
        SkillExportFailure::Refused(format!(
            "cannot resolve target_folder '{target_str}' after creation: {kind}"
        ))
    })?;
    if !target.starts_with(export_root) {
        let (requested, root) = (target_str, export_root.display());
        tracing::error!(target: TRACE_TARGET, requested, %root, "{M_ESCAPE}");
        return Err(SkillExportFailure::Refused(format!(
            "refusing target_folder '{target_str}': resolves outside the {} \
             (path-escape refused; set {SKILLS_EXPORT_ROOT_ENV} to export elsewhere)",
            skills_root_label(SkillsJail::Export)
        )));
    }
    Ok(target)
}

/// #4065 — serialize the SKILL.md frontmatter with the YAML serializer.
///
/// Delegates to [`frontmatter::build_frontmatter_yaml`] with the substrate's
/// reserved-key predicate and visibility binding key.
///
/// # Errors
/// See [`frontmatter::build_frontmatter_yaml`].
fn build_frontmatter_yaml(f: &FrontmatterFields<'_>) -> Result<String, String> {
    build_frontmatter_yaml_with(
        f,
        super::skill_integrity::is_reserved_meta_key,
        super::skill_integrity::VISIBILITY_META_KEY,
    )
}

/// MCP / HTTP / CLI entry point for `memory_skill_export`.
///
/// Resolves the export jail root — [`SKILLS_EXPORT_ROOT_ENV`] when the operator
/// set one, else [`DEFAULT_EXPORT_DIR_NAME`] beside the store `db_path` names —
/// and delegates to [`handle_skill_export_in_root`]. Every WIRE surface (the
/// MCP dispatch, the admin-gated `POST /api/v1/skill/{id}/export` route and the
/// `ai-memory skill export` CLI) goes through here, so the jail is not a
/// per-surface habit.
///
/// #8832 — `read_caller` is the resolved read principal; see
/// [`handle_skill_export_in_root`].
///
/// # Errors
/// A [`resolve_export_root`] refusal, or any error of
/// [`handle_skill_export_in_root`].
pub fn handle_skill_export(
    conn: &Connection,
    db_path: &Path,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    read_caller: Option<&str>,
) -> Result<Value, String> {
    handle_skill_export_classified(conn, db_path, params, active_keypair, read_caller)
        .map_err(|failure| classify_skill_export_failure(&failure).1)
}

/// #9174 R2 — the closed failure of an export. The stored text of a failure
/// (the loader's text, a stored resource path, a governance rule reason, a
/// metadata serializer message) never reaches a caller: the loader text is
/// only classified through [`SkillReadClass`], and every other stored detail
/// goes to the operator log at the site that refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillExportFailure {
    /// The verified load refused `skill_id`; `raw` is classified, never
    /// rendered.
    Read { skill_id: String, raw: String },
    /// A refusal whose text holds only the caller's own `skill_id` /
    /// `target_folder`, fixed labels and an I/O failure kind (#3762).
    Refused(String),
}

/// #9174 R2 — the class of a [`SkillExportFailure`]: the HTTP route maps it
/// to a status, and both surfaces render the text of the same mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillExportClass {
    /// A read refusal, in the vocabulary get, resource and compose share.
    Read(SkillReadClass<'static>),
    /// An export refusal of the request itself.
    Refused,
}

/// #9174 R2 — the ONE caller text of an export failure, for the MCP tool,
/// the CLI and the HTTP route alike (#3762 parity by construction).
#[must_use]
pub fn classify_skill_export_failure(failure: &SkillExportFailure) -> (SkillExportClass, String) {
    match failure {
        SkillExportFailure::Read { skill_id, raw } => {
            let class = SkillReadClass::classify(raw, skill_id, None);
            if class.is_sanitized() {
                // #1261 — the raw loader text is operator detail.
                let s = skill_id.as_str();
                tracing::error!(target: TRACE_TARGET, skill_id = s, error = %raw, "{M_READ}");
            }
            (SkillExportClass::Read(class), class.caller_text(skill_id))
        }
        SkillExportFailure::Refused(text) => (SkillExportClass::Refused, text.clone()),
    }
}

/// Caller text of an export that refused a STORED resource path: the path
/// itself goes to the operator log only (#9174 R2).
pub const EXPORT_RESOURCE_PATH_REFUSED: &str = "refusing a stored resource with an unsafe path: absolute or parent-directory \
     components are not allowed";
/// Caller text of an export whose governance check refused a write; the rule
/// reason goes to the operator log only (#9174 R2).
pub const EXPORT_GOVERNANCE_REFUSED: &str = "governance refused the export write";
/// Caller text of an export whose stored metadata does not serialize as
/// YAML; the serializer message goes to the operator log only (#9174 R2).
pub const EXPORT_FRONTMATTER_REFUSED: &str =
    "skill metadata is not YAML-representable; nothing was exported";

/// #9174 R2 — [`handle_skill_export`] with the typed failure, for the HTTP
/// route (which maps [`SkillExportClass`] to a status).
///
/// # Errors
/// Every refusal of [`handle_skill_export`], typed.
pub fn handle_skill_export_classified(
    conn: &Connection,
    db_path: &Path,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    read_caller: Option<&str>,
) -> Result<Value, SkillExportFailure> {
    let configured_root = std::env::var(SKILLS_EXPORT_ROOT_ENV).ok();
    let export_root = resolve_export_root(configured_root.as_deref(), db_path)
        .map_err(SkillExportFailure::Refused)?;
    export_in_root(conn, params, active_keypair, &export_root, read_caller)
}

/// #3357 — the export body, with the jail root supplied explicitly.
///
/// Same wire/trusted split #3171 introduced for
/// `handle_namespace_clear_standard`: [`handle_skill_export`] is the
/// root-resolving wire entry, this is the in-process entry that takes an
/// already-chosen root so the confinement can be exercised (and embedders can
/// pin an export root) without mutating process-global env. `export_root` is
/// re-canonicalized and must be an existing directory — this is not an escape
/// hatch, it only names WHICH root applies, and the confinement below is
/// identical either way.
///
/// #8832 / #8834 — the skill is loaded through the single verified read path
/// ([`super::skill_integrity::load_verified_skill`]) for `read_caller`
/// (`None` = the single-operator / admin-gated posture) BEFORE any
/// filesystem write: a skill the caller may not read is not found, and a
/// digest, resource-digest or signature failure exports nothing.
///
/// # Errors
/// - An `export_root` that does not resolve to an existing directory.
/// - `memory_skill_export requires 'skill_id'` / `'target_folder'`.
/// - A `confine_export_target` refusal.
/// - The skill-not-found / integrity / decompress / governance / I/O errors of
///   the export itself.
pub fn handle_skill_export_in_root(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    export_root: &Path,
    read_caller: Option<&str>,
) -> Result<Value, String> {
    export_in_root(conn, params, active_keypair, export_root, read_caller)
        .map_err(|failure| classify_skill_export_failure(&failure).1)
}

/// The export body behind [`handle_skill_export_in_root`], with the typed
/// failure (#9174 R2).
fn export_in_root(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    export_root: &Path,
    read_caller: Option<&str>,
) -> Result<Value, SkillExportFailure> {
    let refused = |text: &str| SkillExportFailure::Refused(text.to_owned());
    let skill_id = params["skill_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| refused("memory_skill_export requires 'skill_id'"))?;

    let target_str = params[param_names::TARGET_FOLDER]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| refused("memory_skill_export requires 'target_folder'"))?;

    // #3357 — CONFINE the caller-supplied folder before ANY filesystem I/O.
    // `target` from here on is the RESOLVED, in-root path; `target_str` is
    // only ever echoed back to the caller.
    //
    // Defensive re-canonicalization: every caller — wire or embedder — gets the
    // same fail-closed guarantee that the root is a real, symlink-resolved
    // directory before any containment decision is made against it. Argument
    // -shape refusals above keep precedence (they are cheaper and more useful
    // to the caller); the root is still settled before any I/O.
    // #3762 — the passed-in root (and its canonicalize failure) is operator
    // detail: the absolute path goes to the operator log, the caller gets
    // the jail label.
    // #3762 — bind the raw io::Result first, so `?` below propagates only the mapped error.
    let raw_root = std::fs::canonicalize(export_root);
    let export_root = raw_root.map_err(|e| {
        let root = export_root.display();
        tracing::error!(target: TRACE_TARGET, %root, error = %e, "{M_ROOT_RES}");
        SkillExportFailure::Refused(format!(
            "{} is not a directory or does not exist",
            skills_root_label(SkillsJail::Export)
        ))
    })?;
    if !export_root.is_dir() {
        let root = export_root.display();
        tracing::error!(target: TRACE_TARGET, %root, "{M_ROOT_DIR}");
        return Err(SkillExportFailure::Refused(format!(
            "{} is not a directory",
            skills_root_label(SkillsJail::Export)
        )));
    }
    let target =
        confine_export_target(target_str, &export_root).map_err(SkillExportFailure::Refused)?;

    // -----------------------------------------------------------------------
    // Load the skill through the verified read path (#8832 / #8834)
    // -----------------------------------------------------------------------
    // Visibility, every resource digest, the skill digest and any signature
    // are checked here, before the first write below. The bounded (#1933)
    // body and resource decode happens inside the verified load.
    let skill =
        super::skill_integrity::load_verified_skill(conn, skill_id, read_caller).map_err(|e| {
            SkillExportFailure::Read {
                skill_id: skill_id.to_owned(),
                raw: String::from(e),
            }
        })?;
    let body = String::from_utf8_lossy(&skill.body);

    // -----------------------------------------------------------------------
    // Build SKILL.md text (round-trip-stable)
    // -----------------------------------------------------------------------
    // #4065 — the frontmatter is a TYPED YAML mapping serialized by
    // `serde_yaml_ng` (the same crate `skill_md::parse` reads it with), never
    // hand-quoted text. The old `yaml_quote` escaped `"` but not `\` inside a
    // double-quoted scalar, so `C:\new` re-parsed with a newline and the
    // re-registered digest differed from the advertised identical-digest
    // round-trip; it also dropped every non-string metadata value
    // (composition declarations, parameter schemas) on export.
    let tools: Option<&[String]> = skill.allowed_tools.as_deref().filter(|t| !t.is_empty());
    let frontmatter = build_frontmatter_yaml(&FrontmatterFields {
        namespace: &skill.namespace,
        name: &skill.name,
        description: Some(skill.description.as_str()),
        license: skill.license.as_deref(),
        compatibility: skill.compatibility.as_deref(),
        allowed_tools: tools,
        metadata: skill.metadata.as_object(),
    })
    .map_err(|e| {
        // #9174 R2 — the serializer message quotes stored metadata.
        tracing::error!(target: TRACE_TARGET, skill_id, error = %e, "{M_FM}");
        SkillExportFailure::Refused(EXPORT_FRONTMATTER_REFUSED.to_owned())
    })?;

    let skill_md_content = format!("---\n{frontmatter}\n---\n\n{body}");

    // -----------------------------------------------------------------------
    // Write SKILL.md
    // -----------------------------------------------------------------------
    // v0.7.0 (issue #691 fold-1) — wire the FilesystemWrite gate
    // BEFORE the std::fs::write call. The closure installed by the
    // daemon's bootstrap_serve consults the operator-signed
    // governance_rules table for a refusal verdict (R001/R002/R003
    // glob-based filesystem rules); a refusal short-circuits the
    // export cleanly before any directory is created.
    let skill_md_path = target.join("SKILL.md");
    let skill_md_action = crate::governance::agent_action::AgentAction::FilesystemWrite {
        // #3357 — moved (not cloned): the post-`create_dir_all` containment
        // re-check below rebinds `skill_md_path` from the re-canonicalized
        // target, so this pre-flight value has no further use.
        path: skill_md_path,
        byte_estimate: Some(skill_md_content.len() as u64),
    };
    // Fable HIGH (#3133): this sink is reachable from the CLI one-shot
    // `ai-memory skill export` (`cli::commands::skill` → here), which never
    // installs `GOVERNANCE_PRE_ACTION`. `check_governed` would hard-refuse
    // with `HOOK_NOT_INSTALLED_REASON`. Use `check` (the documented CLI
    // exemption, same rationale as `llm.rs`). MCP/`serve` still consult
    // the installed hook because they install it during bootstrap.
    if let Err(refusal) = crate::governance::wire_check::check(&skill_md_action) {
        // #9174 R2 — the rule reason is operator text: log only.
        let (requested, reason) = (target_str, &refusal.reason);
        tracing::error!(target: TRACE_TARGET, requested, %reason, "{M_GOV_MD}");
        return Err(SkillExportFailure::Refused(
            EXPORT_GOVERNANCE_REFUSED.to_owned(),
        ));
    }
    // #3762 — the `io::Error` Display carries the OS path text: log it for
    // the operator, render the failure class to the caller.
    std::fs::create_dir_all(&target).map_err(|e| {
        let (requested, path) = (target_str, target.display());
        tracing::error!(target: TRACE_TARGET, requested, %path, error = %e, "{M_MKDIR}");
        let kind = skills_io_kind(e.kind());
        SkillExportFailure::Refused(format!(
            "cannot create target_folder '{target_str}': {kind}"
        ))
    })?;
    // #3357 — re-assert containment AFTER the directory exists. `create_dir_all`
    // is the first moment the target is a real inode, so this closes the
    // create-then-swap window in which a co-located attacker replaces a freshly
    // created component with a symlink out of the root between the pre-flight
    // check and the write below. Fail closed: the directory is left in place
    // (creating it is not the dangerous half) but nothing is written.
    let target = verify_post_create_target(target_str, &target, &export_root)?;
    let skill_md_path = target.join("SKILL.md");
    std::fs::write(&skill_md_path, skill_md_content.as_bytes()).map_err(|e| {
        let (requested, path) = (target_str, skill_md_path.display());
        tracing::error!(target: TRACE_TARGET, requested, %path, error = %e, "{M_MD_W}");
        let kind = skills_io_kind(e.kind());
        SkillExportFailure::Refused(format!(
            "cannot write SKILL.md for target_folder '{target_str}': {kind}"
        ))
    })?;

    // -----------------------------------------------------------------------
    // Export resources
    // -----------------------------------------------------------------------
    let mut exported_resources: Vec<String> = Vec::new();
    let resources_root = target.join("resources");
    for resource in &skill.resources {
        let res_path = resource.path.as_str();
        if let Some(content) = &resource.content {
            // #1453 (SEC, MED) — `res_path` is attacker-influenceable: it
            // is persisted verbatim in `skill_resources.resource_path` at
            // register time, so a poisoned skill row could carry
            // `../../etc/cron.d/evil` or an absolute path. `Path::join`
            // with an absolute path REPLACES the base, and `..` traverses
            // upward — either would let the write below escape the
            // export's `resources/` subtree. Reject those components
            // BEFORE decoding, joining, or writing. `CurDir` (`.`) and
            // `Normal` components are safe and pass through.
            let rp = Path::new(&res_path);
            if rp.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                )
            }) {
                // #9174 R2 — the stored path goes to the operator log only.
                let resource_path = res_path;
                tracing::error!(target: TRACE_TARGET, skill_id, resource_path, "{M_RP_BAD}");
                return Err(SkillExportFailure::Refused(
                    EXPORT_RESOURCE_PATH_REFUSED.to_owned(),
                ));
            }
            let res_file = resources_root.join(res_path);
            // Defense-in-depth: the lexical join MUST remain inside the
            // resources root. The component check above is the
            // load-bearing guard; this `starts_with` assertion catches
            // any future shape (e.g. an empty / `.`-only path that
            // normalises oddly) that slips past it.
            if !res_file.starts_with(&resources_root) {
                let resource_path = res_path;
                tracing::error!(target: TRACE_TARGET, skill_id, resource_path, "{M_RP_ESC}");
                return Err(SkillExportFailure::Refused(
                    EXPORT_RESOURCE_PATH_REFUSED.to_owned(),
                ));
            }
            // v0.7.0 (issue #691 fold-1) — per-resource FilesystemWrite
            // gate. Same uniform wire_check shape as the SKILL.md write
            // above; a refusal on any resource halts the export at that
            // file (prior writes are kept — partial exports are visible
            // and recoverable by re-running with a less-restrictive
            // ruleset).
            let res_action = crate::governance::agent_action::AgentAction::FilesystemWrite {
                path: res_file.clone(),
                byte_estimate: Some(content.len() as u64),
            };
            // Fable HIGH (#3133): CLI `skill export` one-shot — `check`, not
            // `check_governed`. See the SKILL.md write above.
            if let Err(refusal) = crate::governance::wire_check::check(&res_action) {
                let (rp, reason) = (res_path, &refusal.reason);
                tracing::error!(target: TRACE_TARGET, skill_id, resource_path = rp, %reason, "{M_GOV_R}");
                return Err(SkillExportFailure::Refused(
                    EXPORT_GOVERNANCE_REFUSED.to_owned(),
                ));
            }
            if let Some(parent) = res_file.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    let path = parent.display();
                    tracing::error!(target: TRACE_TARGET, %path, error = %e, "{M_RES_DIR}");
                    let kind = skills_io_kind(e.kind());
                    SkillExportFailure::Refused(format!("cannot create resource directory: {kind}"))
                })?;
            }
            std::fs::write(&res_file, content).map_err(|e| {
                let path = res_file.display();
                tracing::error!(target: TRACE_TARGET, %path, error = %e, "{M_RES_W}");
                let kind = skills_io_kind(e.kind());
                SkillExportFailure::Refused(format!("cannot write an exported resource: {kind}"))
            })?;
            exported_resources.push(resource.path.clone());
        }
    }

    // -----------------------------------------------------------------------
    // Signed event for export
    // -----------------------------------------------------------------------
    let event_payload = json!({
        "skill_id": skill_id,
        "namespace": skill.namespace,
        "name": skill.name,
        "action": "export",
        (field_names::TARGET_FOLDER): target_str,
    });
    let ev_bytes = serde_json::to_vec(&event_payload).unwrap_or_default();
    let ev_hash = payload_hash(&ev_bytes);
    let agent_id = active_keypair
        .map(|kp| kp.agent_id.clone())
        .or_else(|| skill.signing_agent.clone())
        .unwrap_or_else(|| "anonymous".to_string());
    let event = SignedEvent {
        id: Uuid::new_v4().to_string(),
        agent_id: agent_id.clone(),
        event_type: crate::signed_events::event_types::SKILL_EXPORTED.to_string(),
        payload_hash: ev_hash,
        signature: None,
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..SignedEvent::default()
    };
    // #10830 (`S3-P1-2`) — fail-closed audit append (never swallow).
    append_signed_event(conn, &event).map_err(|e| {
        SkillExportFailure::Refused(crate::error_text::mcp_foreign_err(
            "skill_export audit append",
            e,
        ))
    })?;

    let digest_hex: String = skill.digest.iter().map(|b| format!("{b:02x}")).collect();

    let mut response = json!({
        "exported": true,
        "skill_id": skill_id,
        (field_names::TARGET_FOLDER): target_str,
        "digest": digest_hex,
        "resources_exported": exported_resources.len(),
        "files": exported_resources,
    });
    // #2024 — surface the retired flag so a by-id caller can honor it.
    super::skill_retire::apply_retired_fields(conn, skill_id, &mut response);
    Ok(response)
}

// --- D1.5 (#986): per-tool McpTool impl for memory_skill_export ---

use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_skill_export`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SkillExportRequest {
    /// Skill UUID.
    pub skill_id: String,

    /// Destination dir (created if absent).
    pub target_folder: String,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_skill_export`.
#[allow(dead_code)]
pub struct SkillExportTool;

impl McpTool for SkillExportTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_SKILL_EXPORT
    }
    fn description() -> &'static str {
        "Export a skill to a folder; re-register produces identical digest."
    }
    fn docs() -> &'static str {
        "L1-5: write SKILL.md + resources/ to target_folder. Round-trip identical SHA-256. Emits skill.exported signed_events row."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<SkillExportRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Other.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_skill_export`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn skill_export_parity_986() {
        let derived = derived_props_for::<SkillExportRequest>();
        assert_property_set_parity("memory_skill_export", &derived);
        assert_descriptions_match("memory_skill_export", &derived);
    }

    #[test]
    fn skill_export_tool_metadata_986() {
        assert_eq!(SkillExportTool::name(), "memory_skill_export");
        assert_eq!(SkillExportTool::family(), "other");
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "skill_export/tests_export.rs"]
mod tests;

#[cfg(test)]
#[path = "skill_export/tests_jail_3357.rs"]
mod jail_3357_tests;

#[cfg(test)]
#[path = "skill_export/tests_jail_3762.rs"]
mod jail_3762_tests;

/// Kept in `skill_export.rs` so the `#8950` raw-write census count stays at 3
/// without editing the shared census table.
#[cfg(test)]
mod jail_3357_file_root_tests {
    use super::*;

    #[test]
    fn a_file_is_not_a_valid_export_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("ai-memory.db");
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").expect("write");
        assert!(resolve_export_root(Some(file.to_str().expect("utf8")), &db_path).is_err());
    }
}
