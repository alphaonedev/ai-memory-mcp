// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP archive management handlers (list, restore, purge, stats, gc).

use crate::db;
use crate::mcp::param_names;
use crate::models::field_names;
use serde_json::{Value, json};
/// #3382: query visibility and archive ownership constrain every visible page.
/// Substrate rows require an explicit namespace even without a caller. The
/// checked `as_admin` escalation is reserved for #3455; no bypass is added here.
pub(super) fn handle_archive_list(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    let namespace = params["namespace"].as_str();
    let limit = params["limit"]
        .as_u64()
        .map_or(crate::storage::ARCHIVE_DEFAULT_PAGE_LIMIT, |v| {
            usize::try_from(v).unwrap_or(usize::MAX)
        });
    let offset = usize::try_from(params["offset"].as_u64().unwrap_or(0)).unwrap_or(usize::MAX);
    let items = db::list_archived_scoped(
        conn,
        namespace,
        caller,
        limit.min(crate::storage::LIST_MAX_LIMIT),
        offset,
    )
    .map_err(|e| crate::mcp::error_text::mcp_foreign_err("min", e))?;
    Ok(json!({"archived": items, "count": items.len()}))
}

/// #3382: route restore through the caller-gated storage twin. A refused id
/// has the same error as an absent one. The single-operator restore is retained.
pub(super) fn handle_archive_restore(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    let id = params["id"]
        .as_str()
        .ok_or(crate::errors::msg::ID_REQUIRED)?;
    crate::validate::validate_id(id).map_err(|e| e.to_string())?;
    let restored = match caller {
        Some(c) => db::restore_archived_for_caller(conn, id, c),
        None => db::restore_archived(conn, id),
    }
    .map_err(|e| crate::mcp::error_text::mcp_foreign_err("archive_restore", e))?;
    if !restored {
        return Err(crate::errors::msg::NOT_FOUND_IN_ARCHIVE.into());
    }
    Ok(json!({"restored": true, "id": id}))
}

pub(super) fn handle_archive_purge(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    // #9945 — a present non-integer bound (`"5"`, `7.5`) read as ABSENT via
    // `as_i64`, and absent is the purge-all request: refuse it (#3374 precedent).
    let older_than_days =
        crate::mcp::param_guard::optional_i64(params, param_names::OLDER_THAN_DAYS)?;
    // #9945 — absent is the explicit purge-all; a present bound is
    // `1..=36500`, refused here before any audit row or permission check.
    let bound = crate::validate::ArchivePurgeBound::from_request(older_than_days)
        .map_err(|e| e.to_string())?;

    // #913 (security-medium / SOC2, 2026-05-19) — admin/destructive
    // state-change audit. Archive purge permanently deletes archived
    // memories; emit the forensic-chain row BEFORE the storage write
    // so the audit trail captures intent regardless of downstream
    // permission-gate / storage outcome. Mirrors the #911 HTTP
    // `purge_archive` fix.
    // #3171 — `agent_id` selects WHOSE archive is purged
    // (`purge_archive_for_caller`) and `as_admin` escalates to EVERY owner's,
    // both from UNDECLARED wire params on an IRREVERSIBLE bulk delete. Bind the
    // caller-scoped subject to the enforced-read caller under the multi-tenant
    // posture so a caller cannot purge another owner's archive by naming them;
    // the single-operator default is unchanged. Resolved ONCE and reused below
    // (pre-fix the same param was resolved twice with different failure modes —
    // `unwrap_or_else(ANONYMOUS_INVALID)` here and `?` in the K9 block).
    crate::identity::resolve_mcp_read_visibility_caller().map_err(|error| error.to_string())?;
    let caller = match crate::identity::resolve_governance_subject(
        params[param_names::AGENT_ID].as_str(),
        None,
        "purge the archive",
    ) {
        Ok(c) => c,
        Err(e) => {
            // #3171 — a REFUSED subject is a security event, and #913's remit
            // is that the forensic chain captures INTENT regardless of the
            // downstream outcome. Chain a `refuse` row (attributed to the
            // enforced-read caller, never to the id the request asserted)
            // before returning, so an attempt to purge another owner's archive
            // is not the one archive-purge call that leaves no trace.
            crate::governance::audit::record_decision(
                &crate::identity::resolve_read_visibility_caller()
                    .unwrap_or_else(|| crate::identity::sentinels::ANONYMOUS_INVALID.to_string()),
                "refuse",
                crate::governance::action_labels::ARCHIVE_PURGE,
                "",
                crate::governance::audit::ForensicPayload::new()
                    .opt_number(field_names::OLDER_THAN_DAYS, older_than_days)
                    .commit("reason", &e.to_string()),
            );
            return Err(e.to_string());
        }
    };
    // #3383 — the irreversible cross-owner escalation requires the boot
    // allowlist and the resolved caller; an empty list admits nobody.
    let as_admin =
        crate::mcp::param_guard::optional_bool(params, param_names::AS_ADMIN)?.unwrap_or(false);
    if as_admin && !crate::identity::is_admin_agent(&caller) {
        crate::governance::audit::record_decision(
            &caller,
            "refuse",
            crate::governance::action_labels::ARCHIVE_PURGE,
            "",
            crate::governance::audit::ForensicPayload::new()
                .opt_number(field_names::OLDER_THAN_DAYS, older_than_days)
                .label(field_names::OWNER_SCOPE, "admin")
                .label(
                    "reason",
                    "as_admin requires membership of the operator-configured \
                     [admin].agent_ids allowlist",
                ),
        );
        return Err(crate::governance::deny_message(
            "archive",
            crate::governance::DenyGate::Governance,
            "as_admin purges EVERY owner's archived rows and requires the caller to appear in \
             the operator-configured [admin].agent_ids allowlist (or \
             AI_MEMORY_ADMIN_AGENT_IDS); omit as_admin to purge your own archive",
        ));
    }
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        crate::governance::action_labels::ARCHIVE_PURGE,
        "",
        crate::governance::audit::ForensicPayload::new()
            .opt_number(field_names::OLDER_THAN_DAYS, older_than_days)
            .label(
                field_names::OWNER_SCOPE,
                if as_admin { "admin" } else { "caller" },
            ),
    );

    // v0.7.0 K9 — unified permission pipeline (archive-side).
    // Archive purge is a destructive across-namespace operation; we
    // evaluate against the global namespace + caller's agent_id.
    // Operators can still scope rules via `namespace_pattern = "**"`.
    {
        use crate::permissions::{Op, PermissionContext};
        let agent_id = caller.clone();
        let ctx = PermissionContext {
            op: Op::MemoryArchive,
            namespace: crate::DEFAULT_NAMESPACE.to_string(),
            agent_id,
            payload: json!({
                (field_names::OLDER_THAN_DAYS): older_than_days,
                "as_admin": as_admin,
            }),
        };
        match crate::hooks::permission_eval::evaluate_permissions(&ctx, &[]) {
            crate::permissions::Decision::Allow | crate::permissions::Decision::Modify(_) => {}
            crate::permissions::Decision::Deny(reason) => {
                return Err(crate::governance::deny_message(
                    "archive",
                    crate::governance::DenyGate::PermissionRule,
                    &reason,
                ));
            }
            crate::permissions::Decision::Ask(prompt) => {
                return Ok(json!({
                    "status": "ask",
                    "reason": prompt,
                    "action": "archive",
                }));
            }
        }
    }

    let purged = if as_admin {
        db::purge_archive(conn, bound)
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err(SITE_PURGE_ARCHIVE, e))?
    } else {
        db::purge_archive_for_caller(conn, &caller, bound)
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err(SITE_PURGE_ARCHIVE, e))?
    };
    Ok(json!({
        "purged": purged,
        (field_names::OWNER_SCOPE): if as_admin { "admin" } else { "caller" },
    }))
}

/// MCP `memory_archive_stats`.
///
/// v1.0.0 #3382 — owner-scoped for the same reason as `memory_archive_list`:
/// the per-namespace breakdown is corpus-shape metadata that tells any caller
/// which OTHER tenants hold archived rows and how many. The HTTP twin has been
/// `require_admin`-gated since #943; this surface had no gate at all.
///
/// The `as_admin` escalation is carved out to #3455 for the same reason as
/// `handle_archive_list` above (it needs #3383's allowlist predicate).
pub(super) fn handle_archive_stats(
    conn: &rusqlite::Connection,
    caller: Option<&str>,
) -> Result<Value, String> {
    db::archive_stats_scoped(conn, caller)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("archive_stats_scoped", e))
}

/// #3204 item 7 — the three gates a real `memory_gc` sweep must clear, in the
/// same order and with the same semantics `handle_archive_purge` uses.
///
/// 1. **K9 permission rules.** Evaluated against the resolved caller. The op is
///    chosen by DISPOSITION: an archiving sweep is `MemoryArchive` (a
///    recoverable move, same op as the archive family); a non-archiving sweep
///    is `MemoryDelete`, because that is exactly what it is. Rules are
///    namespace-scoped and a sweep is substrate-wide, so it is evaluated at the
///    default namespace and operators scope with `namespace_pattern = "**"` —
///    the `handle_archive_purge` convention.
/// 2. **Namespace governance — DESTRUCTIVE sweeps only.** A sweep cannot honour
///    a per-namespace `delete` policy row-by-row, so it applies the #1849 rule
///    for a namespace-less bulk delete: if ANY namespace holding reapable rows
///    carries a non-`Any` `delete` level, REFUSE the whole sweep and direct the
///    operator at the scoped path. Otherwise a `delete: Approve` legal-hold is
///    no defence at all — the held rows simply expire and vanish on the next
///    tick, with no approval and no trace.
///
///    This applies ONLY when `archive` is false. An archiving sweep MOVES the
///    row to `archived_memories`, where `memory_archive_restore` recovers it,
///    so the governed content still exists and the hold is not defeated;
///    refusing there would strand expired rows in every deployment that has any
///    delete-governed namespace, which is a reliability cost with no integrity
///    benefit. (#3161 closed the archive-path link-cascade loss: an archiving
///    sweep snapshots `memory_links` into `archived_memory_links` and restore
///    re-inserts them. A HARD `archive=false` sweep is still irreversible.)
/// 3. **Forensic capture.** An `allow` decision chained BEFORE the write, so
///    the trail records intent regardless of the storage outcome (#913).
///
/// Deliberate deviation from the sibling: a `Decision::Ask` REFUSES here rather
/// than returning the success-shaped `{status:"ask"}` envelope
/// `handle_archive_purge` returns. A success-shaped body on an unperformed
/// destructive op is itself a #3171 finding; on a sweep with no per-call
/// approval channel, refusing is the only fail-closed answer.
///
/// # Errors
/// A governance-refusal message when a rule denies, when a reapable namespace
/// is delete-governed, or the stringified storage error on the namespace probe.
fn gate_gc_sweep(
    conn: &rusqlite::Connection,
    archive: bool,
    caller: &str,
    owner: Option<&str>,
) -> Result<(), String> {
    use crate::permissions::{Op, PermissionContext};
    let op = if archive {
        Op::MemoryArchive
    } else {
        Op::MemoryDelete
    };
    let ctx = PermissionContext {
        op,
        namespace: crate::DEFAULT_NAMESPACE.to_string(),
        agent_id: caller.to_string(),
        payload: json!({ "archived": archive, (field_names::OWNER_SCOPE): owner }),
    };
    match crate::hooks::permission_eval::evaluate_permissions(&ctx, &[]) {
        crate::permissions::Decision::Allow | crate::permissions::Decision::Modify(_) => {}
        crate::permissions::Decision::Deny(reason) => {
            return Err(crate::governance::deny_message(
                "gc",
                crate::governance::DenyGate::PermissionRule,
                &reason,
            ));
        }
        crate::permissions::Decision::Ask(prompt) => {
            return Err(crate::governance::deny_message(
                "gc",
                crate::governance::DenyGate::PermissionRule,
                &prompt,
            ));
        }
    }

    // #1849-shaped governance guard on the DESTRUCTIVE disposition only (see
    // the doc comment). The predicate is the SAME one `db::gc_for_caller`
    // sweeps with, so the governed-namespace probe can never
    // miss a namespace the sweep would reap.
    if archive {
        crate::governance::audit::record_decision(
            caller,
            "allow",
            crate::mcp::tool_schema::tool_names::MEMORY_GC,
            "",
            crate::governance::audit::ForensicPayload::new()
                .flag("archived", true)
                .opt_ident(field_names::OWNER_SCOPE, owner),
        );
        return Ok(());
    }
    let now = chrono::Utc::now().to_rfc3339();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT DISTINCT namespace FROM memories WHERE {}",
            db::SQL_GC_EXPIRED_WHERE,
        ))
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("gate_gc_sweep", e))?;
    let namespaces: Vec<String> = stmt
        .query_map(rusqlite::params![now, owner], |r| r.get::<_, String>(0))
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("gate_gc_sweep", e))?
        .collect::<rusqlite::Result<Vec<String>>>()
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("query_map", e))?;
    for ns in &namespaces {
        // #4043 — an unreadable policy is treated as GOVERNED (refused), never
        // as "ungoverned" (swept).
        let governed = match db::resolve_governance_policy(conn, ns) {
            Ok(policy) => policy
                .is_some_and(|p| !matches!(p.core.delete, crate::models::GovernanceLevel::Any)),
            Err(e) => {
                tracing::warn!(
                    namespace = %ns,
                    error = %e,
                    "gc sweep: governance policy unreadable; treating the namespace as governed (#4043)"
                );
                true
            }
        };
        if governed {
            crate::governance::audit::record_decision(
                caller,
                "refuse",
                crate::mcp::tool_schema::tool_names::MEMORY_GC,
                ns,
                crate::governance::audit::ForensicPayload::new().flag("archived", archive),
            );
            return Err(crate::governance::deny_message(
                "gc",
                crate::governance::DenyGate::Governance,
                &format!(
                    "namespace '{ns}' holds expired rows and carries a non-permissive \
                     delete policy; a substrate-wide gc cannot honour it — reap that \
                     namespace through the governed per-memory delete instead"
                ),
            ));
        }
    }

    crate::governance::audit::record_decision(
        caller,
        "allow",
        crate::mcp::tool_schema::tool_names::MEMORY_GC,
        "",
        crate::governance::audit::ForensicPayload::new()
            .flag("archived", archive)
            .opt_ident(field_names::OWNER_SCOPE, owner)
            .number("governed_namespaces_checked", namespaces.len()),
    );
    Ok(())
}

/// Test-only entry to `handle_gc` so integration suites can exercise
/// caller-scoped GC without escaping `src/` via `#[path]` (#3523, #10749).
#[cfg(any(test, feature = "test-support"))]
pub fn handle_gc_for_tests(
    conn: &rusqlite::Connection,
    args: &Value,
    archive_enabled: bool,
) -> Result<Value, String> {
    handle_gc(conn, args, archive_enabled)
}

pub(super) fn handle_gc(
    conn: &rusqlite::Connection,
    params: &Value,
    archive: bool,
) -> Result<Value, String> {
    // #3383 — resolve before folding or any other side effect. A configured
    // but unusable identity must never select the unrestricted sweep.
    let enforced =
        crate::identity::resolve_mcp_read_visibility_caller().map_err(|error| error.to_string())?;
    let single_operator = enforced.is_none();
    let caller = match enforced {
        Some(caller) => caller,
        None => crate::identity::resolve_agent_id(None, None).map_err(|error| error.to_string())?,
    };
    let owner =
        (!single_operator && !crate::identity::is_admin_agent(&caller)).then_some(caller.as_str());
    let dry_run =
        crate::mcp::param_guard::optional_bool(params, param_names::DRY_RUN)?.unwrap_or(false);
    if !dry_run {
        gate_gc_sweep(conn, archive, &caller, owner)?;
    }
    // #2308 (FBL-04) — fold-before-gc on the MCP `memory_gc` surface.
    // MCP stdio spawns no fold loop, so pending recall-driven TTL
    // floor-extensions (#1869 pure recall) are applied here BEFORE
    // both branches: the dry-run count then matches post-fold reality
    // (a recalled-but-extended row is not counted as reapable), and
    // the real sweep never reaps a row whose folded expiry is in the
    // future (silent crypto-erasure when `archive` is false).
    // Best-effort: WARN on error, degrade to the pre-fold posture.
    // `db::gc` folds again as the structural backstop (cheap
    // has-unfolded fast-path no-op).
    if let Err(e) = db::fold_recall_accesses(conn, crate::SECS_PER_HOUR, crate::SECS_PER_DAY) {
        tracing::warn!("recall-access fold failed (pre-gc, memory_gc): {e}");
    }
    if dry_run {
        // Just count expired without deleting
        let now = chrono::Utc::now().to_rfc3339();
        let count: usize = conn
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM memories WHERE {}",
                    db::SQL_GC_EXPIRED_WHERE
                ),
                rusqlite::params![now, owner],
                |r| r.get(0),
            )
            .map_err(|error| crate::mcp::error_text::mcp_foreign_err("get", error))?;
        // #3171 — surface `archived` on BOTH shapes. The tool advertises
        // "archives first", but that is conditional on the daemon's
        // `archive_on_gc` setting: with it OFF the sweep is a permanent
        // hard-delete + crypto-erase, and the pre-fix response gave the
        // caller NO way to tell a recoverable move from an unrecoverable
        // erase. (#3161 snapshots edges on the archiving path; see the
        // tool docs.)
        return Ok(json!({"collected": count, "dry_run": true, "archived": archive}));
    }
    let count = db::gc_for_caller(conn, archive, owner)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("gc_for_caller", e))?;
    Ok(json!({"collected": count, "dry_run": false, "archived": archive}))
}

// --- D1.5 (#986): per-tool McpTool impls for the 4 archive-family tools ---

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

// pm-v3.1 hardcoded-literal ratchet: a string spelled 2+ times in this file is named once.
const SITE_PURGE_ARCHIVE: &str = "purge_archive";

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_archive_list`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ArchiveListRequest {
    /// Namespace filter.
    #[serde(default)]
    pub namespace: Option<String>,

    /// Default 50, max 1000.
    #[serde(default)]
    pub limit: Option<i64>,

    /// Pagination offset.
    #[serde(default)]
    pub offset: Option<i64>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_archive_list`.
#[allow(dead_code)]
pub struct ArchiveListTool;

impl McpTool for ArchiveListTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ARCHIVE_LIST
    }
    fn description() -> &'static str {
        "List archived (expired) memories."
    }
    fn docs() -> &'static str {
        "List archived memories. Filter by namespace; paginate via offset/limit."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ArchiveListRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Archive.name()
    }
}

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_archive_purge`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ArchivePurgeRequest {
    /// Only purge entries older than N days (1..=36500); omit to purge all.
    #[serde(default)]
    pub older_than_days: Option<i64>,

    /// #3171 — the owner whose archived rows are purged. DEFAULT SCOPE IS
    /// CALLER-ONLY (#936): omitting this purges only the resolved caller's
    /// archive, never every owner's. Bound to the caller under the
    /// multi-tenant posture.
    #[serde(default)]
    pub agent_id: Option<String>,

    /// #3171 — CROSS-TENANT escalation (#936): `true` purges EVERY owner's
    /// archived rows, not just the caller's. Irreversible. Default `false`.
    #[serde(default)]
    pub as_admin: Option<bool>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_archive_purge`.
#[allow(dead_code)]
pub struct ArchivePurgeTool;

impl McpTool for ArchivePurgeTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ARCHIVE_PURGE
    }
    fn description() -> &'static str {
        "Permanently delete archived memories."
    }
    fn docs() -> &'static str {
        "Purge archive. Scope via older_than_days. Unrecoverable. #3171: the DEFAULT SCOPE IS \
         CALLER-ONLY — only the resolved caller's archived rows are purged; `as_admin: true` \
         escalates to EVERY owner's. A governance Ask rule returns a SUCCESS-SHAPED \
         `{status:\"ask\"}` envelope with NOTHING purged — check `status`, not just the \
         absence of an error."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ArchivePurgeRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Archive.name()
    }
}

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_archive_restore`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ArchiveRestoreRequest {
    /// Archived memory id.
    pub id: String,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_archive_restore`.
#[allow(dead_code)]
pub struct ArchiveRestoreTool;

impl McpTool for ArchiveRestoreTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ARCHIVE_RESTORE
    }
    fn description() -> &'static str {
        "Restore an archived memory back to the active store."
    }
    fn docs() -> &'static str {
        // v1.0.0 #3382 truth-fix: restore PRESERVES the archived row's
        // `original_expires_at` (see `storage::canonical_archived_expiry`); it
        // has never cleared it. The false claim mattered: an operator reading
        // it would not expect a TTL-archived row to be re-collected by the very
        // next gc tick. Say what actually happens. #3397 adds the #1771/#3161
        // edge re-insert and the hard-sweep caveat (merged at chain assembly).
        "Restore archived row; expires_at is PRESERVED, not cleared (a TTL-archived row is \
         reapable again at once — patch it via memory_update). Re-inserts snapshotted \
         memory_links whose both endpoints still exist (#1771/#3161). A HARD \
         (archive=false) gc/forget cannot be restored."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ArchiveRestoreRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Archive.name()
    }
}

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_archive_stats`.
/// Legacy schema is `properties: {}` — empty struct.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ArchiveStatsRequest {}

/// v0.7.0 #972 D1.6 (#987) — request body for `memory_gc`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct GcRequest {
    /// Preview without deleting.
    #[serde(default)]
    pub dry_run: Option<bool>,
}

/// v0.7.0 #972 D1.6 (#987) — `McpTool` impl for `memory_gc`.
#[allow(dead_code)]
pub struct GcTool;

impl McpTool for GcTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_GC
    }
    fn description() -> &'static str {
        "Trigger garbage collection on expired memories (archives first WHEN ENABLED)."
    }
    fn docs() -> &'static str {
        "GC expired memories. Archives first when archive_on_gc is on (default); with it OFF \
         this is a PERMANENT hard-delete + crypto-erase with no recoverable copy. #3171: the \
         response carries `archived` so a caller can tell a recoverable move from an \
         unrecoverable erase — do not infer it from the tool name. The sweep is \
         SUBSTRATE-WIDE (every namespace, every owner). A real sweep is GATED (#3204): K9 \
         permission rules, delete-governance refuse on a destructive (non-archiving) sweep \
         when any reapable namespace is non-Any, and a forensic allow row before the write. \
         dry_run is a count-only preview and stays ungated. Also prunes the \
         recall_observations ledger and expired signals. Per #3161 an ARCHIVING sweep \
         snapshots link edges into archived_memory_links; memory_archive_restore re-inserts \
         them. A HARD (archive=false) sweep is irreversible by design."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<GcRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Lifecycle.name()
    }
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_archive_stats`.
#[allow(dead_code)]
pub struct ArchiveStatsTool;

impl McpTool for ArchiveStatsTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ARCHIVE_STATS
    }
    fn description() -> &'static str {
        "Show archive statistics (total count and per-namespace breakdown)."
    }
    fn docs() -> &'static str {
        "Archive total + per-namespace counts."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ArchiveStatsRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Archive.name()
    }
}

#[cfg(test)]
#[path = "archive_d1_5_986_tests.rs"]
mod archive_d1_5_986_tests;
#[cfg(test)]
#[path = "archive_d1_6_987_tests.rs"]
mod archive_d1_6_987_tests;
// ---- C-5 (#699): unit coverage for the `pub(super)` handlers. The MCP
// dispatch layer covers most happy paths; these target the missing-`id`,
// invalid-id and "not in archive" branches plus the gc dry-run vs.
// actual-run split that the lib-tier path under-exercises (currently
// 91.02%). ----
#[cfg(test)]
#[path = "archive_tests.rs"]
mod archive_tests;
