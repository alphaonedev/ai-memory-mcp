// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Set the standard memory for a namespace, with optional parent for rule layering.
pub fn set_namespace_standard(
    conn: &Connection,
    namespace: &str,
    standard_id: &str,
    parent: Option<&str>,
) -> Result<()> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // Verify the memory exists (but allow cross-namespace — shared policy)
    let _mem = get(conn, standard_id)?.ok_or_else(|| {
        // #962 typed envelope — 404 NOT_FOUND.
        anyhow::Error::new(StorageError::MemoryNotFound {
            id: standard_id.to_string(),
            role: None,
        })
    })?;
    // Resolve parent: explicit > auto-detect by `-` prefix > none
    let resolved_parent = match parent {
        Some(p) => {
            if p == namespace {
                // #962 typed envelope.
                return Err(anyhow::Error::new(StorageError::InvalidArgument {
                    reason: "namespace cannot be its own parent".to_string(),
                }));
            }
            Some(p.to_string())
        }
        // #3188 — a DB fault mid-walk now PROPAGATES (fail-closed) instead of
        // being swallowed into "no parent": binding a rootless (ungoverned)
        // namespace on a transient fault would silently drop governance
        // inheritance. Refuse the write rather than persist a wrong chain.
        None => auto_detect_parent(conn, namespace)?,
    };
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    // #4492 — the chain-depth admission and the row in ONE write transaction.
    connection::in_write_txn(conn, || {
        bind_chain_depth::admit_bind(conn, namespace, resolved_parent.as_deref())?;
        conn.execute(
            "INSERT INTO namespace_meta (namespace, standard_id, updated_at, parent_namespace)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(namespace) DO UPDATE SET standard_id = ?2, updated_at = ?3, parent_namespace = ?4",
            params![namespace, standard_id, now, resolved_parent],
        )?;
        // #10830 (`S3-P1-2`) — atomic in-tx `namespace_meta.standard_set` audit row.
        crate::storage::coordination_audit::emit_in_tx(
            conn,
            crate::signed_events::event_types::NAMESPACE_STANDARD_SET,
            crate::identity::sentinels::DAEMON_PRINCIPAL,
            &[
                namespace,
                standard_id,
                resolved_parent.as_deref().unwrap_or(""),
            ],
        )?;
        Ok(())
    })
}

/// Auto-detect parent namespace by `-` prefix.
/// "ai-memory-tests" → checks "ai-memory" → checks "ai" → first match wins.
///
/// # Errors
///
/// #3188 — FAIL-CLOSED. A genuine DB/IO fault while probing a candidate
/// PROPAGATES rather than being swallowed into "this candidate has no
/// standard". The old `get_namespace_standard(..).ok().flatten()` conflated
/// three outcomes — no row, a severed (NULL `standard_id`) row, and a DB
/// fault — all into `None`, so a transient `SQLITE_BUSY`/IO error would make
/// the walk skip a governing ancestor and bind the namespace as an
/// ungoverned ROOT (a fail-OPEN governance hole). A missing/severed row still
/// means "no standard here → keep walking"; only a real fault errors, which
/// makes [`set_namespace_standard`] refuse the write (fail-closed) instead of
/// persisting a wrong inheritance chain. The postgres twin
/// (`pg_auto_detect_parent` in `src/store/postgres.rs`) uses the identical
/// probe so both backends resolve the SAME parent for `parent = None`.
pub fn auto_detect_parent(conn: &Connection, namespace: &str) -> Result<Option<String>> {
    let mut candidate = namespace.to_string();
    while let Some(pos) = candidate.rfind('-') {
        candidate.truncate(pos);
        if candidate.is_empty() {
            break;
        }
        // Does this candidate have a standard bound? A present row with a
        // non-NULL `standard_id` is a match (keep semantics identical to the
        // former `get_namespace_standard(..).is_some()` probe: a severed NULL
        // row is NOT a standard). `QueryReturnedNoRows` → keep walking; any
        // other rusqlite error is a genuine fault and PROPAGATES (fail-closed).
        match conn.query_row(
            "SELECT 1 FROM namespace_meta WHERE namespace = ?1 AND standard_id IS NOT NULL",
            params![candidate],
            |_| Ok(()),
        ) {
            Ok(()) => return Ok(Some(candidate)),
            Err(rusqlite::Error::QueryReturnedNoRows) => {}
            Err(e) => return Err(anyhow::Error::new(e)),
        }
    }
    Ok(None)
}

/// `#3030` — Three-state result of reading `namespace_meta.standard_id` for a
/// namespace: distinguishes an explicitly severed binding (`standard_id IS NULL`
/// row left behind when the standard memory was deleted/archived, enforcing
/// Owner-floor writes) from an unbound namespace (no row at all).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamespaceStandardRow {
    /// No `namespace_meta` row exists for this namespace.
    Unbound,
    /// A `namespace_meta` row exists with `standard_id IS NULL` (severed).
    Severed,
    /// A `namespace_meta` row exists bound to `standard_id`.
    Bound(String),
}

/// `#3030` — Read the three-state `namespace_meta` binding for `namespace`,
/// propagating real SQLite errors instead of collapsing them to `Unbound`.
///
/// # Errors
/// Propagates SQLite query errors.
pub fn get_namespace_standard_state(
    conn: &Connection,
    namespace: &str,
) -> Result<NamespaceStandardRow> {
    use rusqlite::OptionalExtension as _;
    let row: Option<Option<String>> = conn
        .query_row(SQL_SELECT_NAMESPACE_STANDARD_ID, params![namespace], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(match row {
        None => NamespaceStandardRow::Unbound,
        Some(None) => NamespaceStandardRow::Severed,
        Some(Some(id)) => NamespaceStandardRow::Bound(id),
    })
}

/// Get the standard memory ID for a namespace.
/// Returns `Ok(None)` for both unbound and severed (`standard_id IS NULL`)
/// rows (`#1642` contract), while propagating real SQLite errors (`#3030`).
pub fn get_namespace_standard(conn: &Connection, namespace: &str) -> Result<Option<String>> {
    match get_namespace_standard_state(conn, namespace)? {
        NamespaceStandardRow::Bound(id) => Ok(Some(id)),
        NamespaceStandardRow::Unbound | NamespaceStandardRow::Severed => Ok(None),
    }
}

/// Get the parent namespace for a given namespace.
pub fn get_namespace_parent(conn: &Connection, namespace: &str) -> Option<String> {
    conn.query_row(
        "SELECT parent_namespace FROM namespace_meta WHERE namespace = ?1 AND parent_namespace IS NOT NULL",
        params![namespace],
        |r| r.get(0),
    )
    .ok()
}

/// v0.6.2 (S35): read the full `namespace_meta` row for a namespace so the
/// caller can fan it out to peers. Returns `None` when no standard is set.
/// Mirrors the (`namespace`, `standard_id`, `parent_namespace`, `updated_at`)
/// tuple used by `set_namespace_standard`.
#[allow(clippy::unnecessary_wraps)]
pub fn get_namespace_meta_entry(
    conn: &Connection,
    namespace: &str,
) -> Result<Option<crate::models::NamespaceMetaEntry>> {
    let row = conn
        .query_row(
            "SELECT namespace, standard_id, parent_namespace, updated_at
             FROM namespace_meta WHERE namespace = ?1",
            params![namespace],
            |r| {
                Ok(crate::models::NamespaceMetaEntry {
                    namespace: r.get(0)?,
                    standard_id: r.get(1)?,
                    parent_namespace: r.get(2)?,
                    updated_at: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                })
            },
        )
        .ok();
    Ok(row)
}

/// Clear the standard for a namespace.
/// #3176 / #3758 — read a namespace's three-state standard BINDING on
/// sqlite, the ONE reader behind the SET and CLEAR owner gates (the SAL
/// adapter and the MCP / HTTP funnels that hold the connection directly).
/// `CAST(... AS TEXT)` is the sqlite analogue of postgres' `->>` (both yield
/// the unquoted scalar as text, NULL-preserving) so a non-string `agent_id`
/// cannot become a hard decode error on one backend and a value on the
/// other. Keeping row-presence and owner-nullness SEPARABLE is load-bearing
/// (#2704-F2): collapsing them makes an UNOWNED standard look UNRESOLVABLE.
///
/// # Errors
///
/// Any SQLite error.
pub fn namespace_standard_binding(
    conn: &Connection,
    namespace: &str,
) -> Result<crate::visibility::NamespaceStandardBinding> {
    use rusqlite::OptionalExtension;
    let meta_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM namespace_meta WHERE namespace = ?1)",
        params![namespace],
        |r| r.get::<_, i64>(0),
    )? != 0;
    if !meta_exists {
        return Ok(crate::visibility::NamespaceStandardBinding::NoMetaRow);
    }
    let owner_row: Option<Option<String>> = conn
        .query_row(
            "SELECT CAST(json_extract(m.metadata, '$.agent_id') AS TEXT) \
             FROM namespace_meta nm \
             JOIN memories m ON m.id = nm.standard_id \
             WHERE nm.namespace = ?1",
            params![namespace],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?;
    Ok(match owner_row {
        Some(owner) => crate::visibility::NamespaceStandardBinding::Resolved(owner),
        None => crate::visibility::NamespaceStandardBinding::Unresolvable,
    })
}

pub fn clear_namespace_standard(conn: &Connection, namespace: &str) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    connection::in_write_txn(conn, || {
        let changed = conn.execute(
            "DELETE FROM namespace_meta WHERE namespace = ?1",
            params![namespace],
        )?;
        if changed > 0 {
            // #10830 (`S3-P1-2`) — atomic in-tx `namespace_meta.standard_cleared` audit row.
            crate::storage::coordination_audit::emit_in_tx(
                conn,
                crate::signed_events::event_types::NAMESPACE_STANDARD_CLEARED,
                crate::identity::sentinels::DAEMON_PRINCIPAL,
                &[namespace],
            )?;
        }
        Ok(changed > 0)
    })
}

// ---------------------------------------------------------------------------
// Task 1.9 — governance enforcement + pending_actions CRUD
// ---------------------------------------------------------------------------

/// Build the namespace inheritance chain in **top-down** order
/// (`["*", root, ..., leaf]`). Mirrors and replaces the historical
/// `mcp::build_namespace_chain` so non-MCP call sites (db-layer
/// governance enforcement, HTTP handlers, future hook pipelines) can
/// reuse the same walk.
///
/// Properties (preserved from the prior MCP-only implementation):
/// - cycle-safe (visited set); complete up to `MAX_NAMESPACE_DEPTH`, refused beyond (#4477)
/// - includes the global standard `*` as the most-general entry
/// - prepends explicit `namespace_meta.parent_namespace` ancestors
///   before the `/`-derived hierarchy, supporting flat→hierarchical
///   linking (e.g. legacy `ai-memory` → `ai-memory-mcp`)
///
/// The MCP layer's display path consumes this top-down. The governance
/// resolver in [`resolve_governance_policy`] reverses it for a
/// leaf-first walk (most-specific wins).
#[must_use]
pub fn build_namespace_chain(conn: &Connection, namespace: &str) -> Vec<String> {
    build_namespace_chain_view(conn, namespace, ChainView::Lookup)
        .unwrap_or_else(|e| governance_read::structural_chain_fallback(namespace, &e))
}

/// #2542 — which VIEW of the namespace chain to build.
///
/// `namespace_meta.parent_namespace` is a graft vector. It is populated BOTH by
/// an operator-declared `parent` AND by `-`-prefix [`auto_detect_parent`] when no
/// parent was given (e.g. `acme-corp-attacker` silently adopting `acme-corp` by
/// naming coincidence), and the namespace it points at may belong to a DIFFERENT
/// tenant. `resolve_governance_policy` layers governance/approver policy along
/// that column, so an UNENTITLED parent link installs a foreign tenant's policy
/// over this namespace's writes — the #2542 chain-graft (tenant-isolation +
/// approval hazard).
///
/// - [`ChainView::Lookup`] follows every `parent_namespace` link — the walk is a
///   display / resolution convenience (the documented `ai-memory-tests` →
///   `ai-memory` → `ai` walk), and any disclosure consequence is separately
///   gated by the #2540 visibility filter.
/// - [`ChainView::Governance`] follows each `child → parent` `parent_namespace`
///   link ONLY when it is ENTITLED, checked PER-HOP: the parent is UNOWNED, or its
///   bound standard is owned by the SAME principal as `child` — the namespace that
///   DECLARED the link (NOT the leaf being resolved; a `/`-child inherits its
///   `/`-parent's entitled links structurally). A cross-tenant parent (and
///   everything reached only through it) is DROPPED and a loud WARN is emitted.
///   This is the exact ownership rule the bind gate
///   [`crate::mcp::authorize_namespace_standard_bind`] applies at write time
///   (Route 1); re-applying it per-hop at resolution KEEPS a federation-pushed
///   in-scope parent whose declaring namespace shares its owner (the #2479
///   control — same-principal at the hop) while closing the residual cases the
///   bind gate cannot — a parent that was UNOWNED at bind time and bound by
///   another tenant LATER (a TOCTOU window), a `-`-auto-detected cross-tenant
///   parent, and any pre-#2542 graft already persisted — WITHOUT needing the
///   deferred provenance-persistence. The `/`-derived hierarchy
///   (`namespace_ancestors`) and the global `*` default are structural, never a
///   graft vector, and are always kept.
///
/// TRUTHFUL DIRECTION NOTE: dropping a cross-tenant parent's layer REMOVES a
/// governance restriction the child never legitimately inherited — a deliberate,
/// WARN-observable de-restriction, NOT a silent "fail-closed". It can only ever
/// make the child LESS governed (an ancestor layer is only consulted when the
/// leaf has no policy of its own), and it never touches a parent the operator
/// legitimately owns (or an unowned parent), so a real, entitled approval gate is
/// never bypassed. (Contrast the pre-review Route 2, which stripped EVERY
/// `-`-coincident parent including a legitimately-declared same-owner one — that
/// WAS an approval bypass and is what this ownership gate fixes.)
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChainView {
    /// Full chain including every `parent_namespace` link — lookup / display.
    Lookup,
    /// Entitled-parents-only chain — governance / approver / owner layering (#2542).
    Governance,
}

/// #2542 — the concrete owner (`metadata.agent_id`) of `namespace`'s bound
/// standard, or `None` when the namespace has no standard bound, the pointer is
/// severed / dangling, or the standard is UNOWNED (empty / exact `system` /
/// [`crate::identity::sentinels::SYSTEM_PRINCIPAL`]). The unowned-set mirrors the
/// bind gate [`crate::mcp::authorize_namespace_standard_bind`] exactly.
/// #4043 — a read fault is an `Err`, never "unowned".
fn namespace_standard_owner(conn: &Connection, namespace: &str) -> Result<Option<String>> {
    let Some(sid) = try_get_namespace_standard(conn, namespace)? else {
        return Ok(None);
    };
    let Some(mem) = get(conn, &sid).context("governance: read namespace standard (owner)")? else {
        return Ok(None);
    };
    let Some(owner) = mem
        .metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return Ok(None);
    };
    if owner.is_empty()
        || owner == "system"
        || owner == crate::identity::sentinels::SYSTEM_PRINCIPAL
    {
        Ok(None)
    } else {
        Ok(Some(owner))
    }
}

/// #2542 — whether a single `child → parent` `parent_namespace` link may layer
/// GOVERNANCE. Entitled iff the parent is UNOWNED, or owned by the same principal
/// as `declarer_owner` — the owner of `child`, the namespace whose
/// `namespace_meta` row DECLARED this parent link (NOT the leaf being resolved).
///
/// Comparing per-hop against the DECLARER is exactly the Route-1 bind rule
/// re-checked at resolution: a `child` may only splice a `parent` it is entitled
/// to (unowned or same-principal), which is precisely what
/// [`crate::mcp::authorize_namespace_standard_bind`] authorized at bind time for a
/// local write and what [`crate::federation::receive_auth::inbound_namespace_meta_authorized`]
/// authorized for a federated one. It closes the residual cases the bind gate
/// cannot — a parent UNOWNED at bind and bound by another tenant LATER (TOCTOU),
/// a `-`-auto-detected cross-tenant parent, and any pre-#2542 graft — while
/// KEEPING a federation-pushed in-scope parent whose declaring namespace shares
/// its owner (the #2479 control), because it is same-principal at the hop.
fn parent_link_governance_entitled(
    conn: &Connection,
    declarer_owner: Option<&str>,
    parent: &str,
) -> Result<bool> {
    Ok(match namespace_standard_owner(conn, parent)? {
        None => true, // unowned parent — no cross-tenant authority to graft
        Some(parent_owner) => declarer_owner == Some(parent_owner.as_str()),
    })
}

/// #2542 — one structured WARN per governance resolution that dropped a
/// cross-tenant `parent_namespace` graft, so an operator can see that a
/// namespace named a parent it is not entitled to and the parent's policy was
/// deliberately NOT applied.
fn warn_governance_graft_excluded(resolving_for: &str, child: &str, parent: &str) {
    tracing::warn!(
        target: "ai_memory::governance::chain_graft",
        resolving_for = %resolving_for,
        child = %child,
        parent = %parent,
        "#2542: dropped a cross-tenant `parent_namespace` link from the governance \
         chain — the parent namespace's standard is owned by a DIFFERENT principal \
         than the child namespace that declared the link, so its governance/approver \
         policy was NOT layered. Declare an explicit same-principal parent (or \
         re-bind) to establish legitimate inheritance."
    );
}

/// #4043 — FALLIBLE in the GOVERNANCE view (a dropped ancestor is a dropped
/// policy layer); the LOOKUP view keeps its lenient reads.
fn build_namespace_chain_view(
    conn: &Connection,
    namespace: &str,
    view: ChainView,
) -> Result<Vec<String>> {
    let mut chain: Vec<String> = Vec::new();

    if namespace == "*" {
        chain.push("*".to_string());
        return Ok(chain);
    }

    // Always start with the global standard — most general.
    chain.push("*".to_string());

    // 1. /-derived ancestors. `namespace_ancestors` returns most-specific-first;
    //    reverse for top-down (root ancestor first, then namespace itself last).
    //    #4477 — complete, bounded by MAX_NAMESPACE_DEPTH with a fail-closed
    //    refusal (`governance::chain_depth`, shared with postgres).
    let mut hierarchy_chain: Vec<String> = crate::governance::chain_depth::slash_chain(namespace)?;

    // 2. If the ROOTmost of the /-chain has an explicit `namespace_meta` parent,
    //    prepend that chain (cycle-safe; #4477: every entitled parent is kept
    //    and a walk past MAX_NAMESPACE_DEPTH hops REFUSES, never truncates).
    //    Supports legacy flat namespaces (e.g. `ai-memory` → `ai-memory-mcp`).
    //
    //    #2542 — the GOVERNANCE view STOPS at the first UNENTITLED (cross-tenant)
    //    parent link: it and everything above it are reached only through a graft
    //    that the DECLARING namespace (`current`) is not entitled to, so they must
    //    not layer governance/approver/owner authority. Each hop is checked
    //    PER-HOP against `current`'s own owner (the namespace that declared the
    //    link), NOT the leaf — a `/`-child inherits its `/`-parent's entitled
    //    links structurally, so a federated in-scope parent whose declarer shares
    //    its owner (the #2479 control) is kept even when the leaf is unowned. The
    //    LOOKUP view follows every link.
    if let Some(root) = hierarchy_chain.first().cloned() {
        let mut explicit_above: Vec<String> = Vec::new();
        let mut current = root;
        loop {
            let parent = match view {
                ChainView::Lookup => get_namespace_parent(conn, &current),
                ChainView::Governance => try_get_namespace_parent(conn, &current)?,
            };
            let Some(p) = parent else {
                break;
            };
            if p == "*" || explicit_above.contains(&p) || hierarchy_chain.contains(&p) {
                break;
            }
            if view == ChainView::Governance {
                let declarer_owner = namespace_standard_owner(conn, &current)?;
                if !parent_link_governance_entitled(conn, declarer_owner.as_deref(), &p)? {
                    warn_governance_graft_excluded(namespace, &current, &p);
                    break;
                }
            }
            crate::governance::chain_depth::admit_explicit_parent(&explicit_above)?;
            explicit_above.push(p.clone());
            current = p;
        }
        // `explicit_above` is [immediate-explicit-parent, grandparent, ...];
        // reverse to prepend in top-down order.
        for p in explicit_above.into_iter().rev() {
            chain.push(p);
        }
    }

    // 3. Append the /-derived chain (top-down).
    for entry in hierarchy_chain.drain(..) {
        if !chain.contains(&entry) {
            chain.push(entry);
        }
    }

    Ok(chain)
}

/// #2542 — the GOVERNANCE view of [`build_namespace_chain`]: identical, except a
/// `parent_namespace` link is followed ONLY when ENTITLED (parent unowned or
/// same-principal as the resolving namespace's standard owner); a cross-tenant
/// parent link (and everything above it) is dropped with a WARN, so it cannot
/// graft its governance/approver/owner layer. Every function that LAYERS
/// governance along the chain ([`resolve_governance_policy`],
/// [`resolve_require_approval_above_depth`], [`resolve_skill_promotion_min_depth`],
/// [`namespace_owner`]) walks THIS chain; LOOKUP / display paths keep using
/// [`build_namespace_chain`].
///
/// # Errors
///
/// #4043 — any `namespace_meta` / standard read fault on the walk.
pub fn build_namespace_governance_chain(conn: &Connection, namespace: &str) -> Result<Vec<String>> {
    build_namespace_chain_view(conn, namespace, ChainView::Governance)
}
