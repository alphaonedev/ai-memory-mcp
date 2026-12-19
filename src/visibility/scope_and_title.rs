// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v1.0.0 Consolidation Unit 1 (#3690 / #3695 / #3696 / #3712) — the row that
/// currently HOLDS a `(title, namespace)` slot, as a write funnel read it
/// (`SELECT id, namespace, metadata, lifecycle_state`), for
/// [`title_slot_admission`]. `lifecycle_state` is the raw column text so an
/// unknown value (a state a newer binary wrote) can be refused fail-closed.
#[derive(Debug, Clone, Copy)]
pub struct TitleSlotOccupant<'a> {
    pub id: &'a str,
    pub namespace: &'a str,
    pub metadata: &'a serde_json::Value,
    pub lifecycle_state: &'a str,
}

/// THE ONE admission predicate every create funnel consults before its
/// `ON CONFLICT (title, namespace)` statement, on both adapters — answering
/// BOTH visibility axes (the Conductor's Unit 1 arity ruling):
///
/// * the LIFECYCLE axis, [`crate::models::LifecycleState::title_slot_admission_for`]:
///   a tombstone holds no slot ([`TitleSlotAdmission::Free`] — the store lands
///   beside it, #3690); `quarantined` / `contaminated` / unknown keeps its
///   slot and refuses (#3695);
/// * the SCOPE axis, [`is_visible_by_fields`] (the public predicate every
///   read lane already applies — NOT a fourth copy of it): a live occupant
///   the `viewer` cannot read (another agent's `scope=private` row) is
///   [`TitleSlotAdmission::Refused`] exactly like a hidden one, because the
///   only other outcomes are writing the caller's text into a row they
///   cannot read or inserting beside it, which the live-unique index forbids
///   (#3696).
///
/// `viewer` is the SAME value the read lanes resolve — MCP
/// `identity::resolve_read_visibility_caller()`, HTTP the resolved request
/// agent, SAL `CallerContext` (`None` under `bypass_visibility`) — so a write
/// is never refused on a row the same caller could read; `None` is the
/// documented single-tenant trust-all posture, which decides on the lifecycle
/// axis only. A `Refused` verdict is rendered by every funnel as the typed
/// conflict with an EMPTY id: the row is never named or described.
///
/// The SQL partial index and the in-statement merge backstop stay
/// lifecycle-only on purpose: uniqueness among live rows is a column-level
/// fact; the scope axis is decided here, in Rust, before the statement.
#[must_use]
pub fn title_slot_admission(
    occupant: &TitleSlotOccupant<'_>,
    viewer: Option<&str>,
) -> crate::models::TitleSlotAdmission {
    use crate::models::TitleSlotAdmission;
    match crate::models::LifecycleState::title_slot_admission_for(occupant.lifecycle_state) {
        TitleSlotAdmission::Occupied => match viewer {
            None => TitleSlotAdmission::Occupied,
            Some(caller)
                if is_visible_by_fields(
                    occupant.id,
                    occupant.namespace,
                    occupant.metadata,
                    caller,
                ) =>
            {
                TitleSlotAdmission::Occupied
            }
            Some(_) => TitleSlotAdmission::Refused,
        },
        other => other,
    }
}

/// Consolidation Unit 1 — what a create funnel DOES with its
/// `(title, namespace)` statement, decided ONCE for all THREE
/// [`crate::storage::InsertConflictArm`]s on BOTH adapters by
/// [`title_slot_disposition`]. Every funnel's routing is a match on this
/// value; no adapter re-derives the arm × occupant matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TitleSlotDisposition {
    /// Run the arm's statement as written (`ON CONFLICT (title, namespace)
    /// WHERE <live>`): a fresh insert, a merge into / a no-overwrite refusal
    /// of / a same-id CAS onto the LIVE occupant the viewer may read.
    Proceed,
    /// `RestoreSameId` onto the caller's OWN tombstone (#2887 / #2894): the
    /// tombstone is NOT in the partial index, so the key does not conflict;
    /// the SAME `DO UPDATE` arm is re-targeted at the PRIMARY KEY so the
    /// restore merges IN PLACE and the row stays tombstoned — never a second
    /// live row beside it.
    ProceedByPrimaryKey,
    /// Refuse with the typed conflict. `named` is the occupant's id ONLY when
    /// the viewer may read it (a `RestoreSameId` whose key a DIFFERENT live,
    /// visible row holds — vote Q3); `None` renders the EMPTY id: an occupant
    /// hidden on either axis is never named (#3695 / #3696).
    Refuse { named: Option<String> },
}

/// The occupant facts [`title_slot_disposition`] decides on: the LIVE holder
/// of the key (if any) and the row already stored under the INCOMING id when
/// that row carries the same key but is NOT the holder (a tombstone, or a
/// hidden row) — both with their [`title_slot_admission`] verdict.
#[derive(Debug, Clone)]
pub struct TitleSlotFacts {
    /// `(id, admission)` of the live `(title, namespace)` holder.
    pub holder: Option<(String, crate::models::TitleSlotAdmission)>,
    /// Admission of the same-id, same-key row that is not the holder.
    pub same_id_hidden: Option<crate::models::TitleSlotAdmission>,
}

/// THE ONE arm × occupant matrix (the Conductor's Unit 1 ruling: a same-id
/// occupant must have an EXPLICIT verdict, and no adapter may build a second
/// source of truth for it):
///
/// | occupant                                   | Merge         | Refuse        | RestoreSameId          |
/// |--------------------------------------------|---------------|---------------|------------------------|
/// | none (free slot)                           | Proceed       | Proceed       | Proceed                |
/// | live holder, visible, SAME id              | Proceed(merge)| Proceed(DO NOTHING → typed, own id) | Proceed (CAS merges) |
/// | live holder, visible, DIFFERENT id         | Proceed(merge)| Proceed(DO NOTHING → typed, named)  | Refuse { named }     |
/// | live holder hidden on either axis          | Refuse{None}  | Refuse{None}  | Refuse{None}           |
/// | no holder; own TOMBSTONE under this key    | Refuse{None}  | Refuse{None}  | ProceedByPrimaryKey    |
/// | no holder; own HIDDEN row under this key   | Refuse{None}  | Refuse{None}  | Refuse{None}           |
///
/// `Proceed` on the Refuse arm still refuses at the statement (`DO NOTHING`
/// returns no row) — that refusal is typed and names the occupant only when
/// the funnel's viewer-scoped probe may (the funnel re-probes with the same
/// viewer). A Merge / Refuse write reusing a tombstone's OWN id is the #3690
/// defect shape (a store that lands in a hidden row) and is refused; only a
/// RESTORE may write into an own tombstone, in place.
#[must_use]
pub fn title_slot_disposition(
    arm: crate::storage::InsertConflictArm,
    incoming_id: &str,
    facts: &TitleSlotFacts,
) -> TitleSlotDisposition {
    use crate::models::TitleSlotAdmission;
    use crate::storage::InsertConflictArm;
    if let Some((holder_id, admission)) = &facts.holder {
        return match admission {
            TitleSlotAdmission::Refused => TitleSlotDisposition::Refuse { named: None },
            // A tombstone is never the holder (the index excludes it); a
            // future predicate that answered `Free` for a holder would be a
            // hole, so it is treated as occupied by construction.
            TitleSlotAdmission::Occupied | TitleSlotAdmission::Free => {
                if arm == InsertConflictArm::RestoreSameId && holder_id != incoming_id {
                    TitleSlotDisposition::Refuse {
                        named: Some(holder_id.clone()),
                    }
                } else {
                    TitleSlotDisposition::Proceed
                }
            }
        };
    }
    match (facts.same_id_hidden, arm) {
        (None, _) => TitleSlotDisposition::Proceed,
        (Some(TitleSlotAdmission::Free), InsertConflictArm::RestoreSameId) => {
            TitleSlotDisposition::ProceedByPrimaryKey
        }
        (Some(_), _) => TitleSlotDisposition::Refuse { named: None },
    }
}

/// #3386 — which arm of the visibility rule a row's `metadata.scope` selects.
///
/// Extracted so the scope classification lives at exactly ONE site. Before
/// #3386 the `match` below WAS [`is_visible_by_fields`]'s body, which meant any
/// surface needing to distinguish "visible because this principal OWNS the row"
/// from "visible because the row's scope is broad" had to re-derive the
/// classification — precisely the duplication #951 exists to prevent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum ScopeArm {
    /// Owner-keyed private: an absent `scope` key, an explicit `private`, or
    /// (per #2633) any unrecognised token outside [`LEGACY_BROAD_SCOPES`].
    OwnerPrivate,
    /// `collective`, or a member of the closed [`LEGACY_BROAD_SCOPES`] set.
    Broad,
    /// `team` / `unit` / `org` — #1921 subtree-restricted. The payload is the
    /// namespace-ancestor index (1 / 2 / 3).
    Subtree(usize),
}

/// #8758 — the visibility arm `memory` is in; the scope component of
/// [`crate::partition::PartitionKey`].
pub(crate) fn scope_arm_of(memory: &crate::models::Memory) -> ScopeArm {
    classify_scope(&memory.id, &memory.namespace, &memory.metadata)
}

/// Classify `metadata.scope` into the arm [`is_visible_by_fields`] dispatches
/// on. `id` / `namespace` are used only for the #2633 unrecognised-token WARN.
pub(super) fn classify_scope(id: &str, namespace: &str, metadata: &serde_json::Value) -> ScopeArm {
    use crate::models::namespace::MemoryScope;
    let scope_str = metadata
        .get(crate::META_KEY_SCOPE)
        .and_then(serde_json::Value::as_str);
    match scope_str.map(MemoryScope::from_str) {
        // Field absent → default private (owner-keyed).
        None => ScopeArm::OwnerPrivate,
        // Present but not a `MemoryScope`: the closed legacy set is honoured
        // broadly; every other token degrades to the absent-key default.
        Some(None) => {
            let raw = scope_str.unwrap_or_default();
            if is_legacy_broad_scope(raw) {
                ScopeArm::Broad
            } else {
                tracing::warn!(
                    target: "visibility.unknown_scope",
                    memory_id = %id,
                    namespace = %namespace,
                    scope = %raw,
                    "unrecognised metadata.scope token; treating as private (#2633). \
                     Valid scopes: {}",
                    crate::models::namespace::VALID_SCOPES.join(", ")
                );
                ScopeArm::OwnerPrivate
            }
        }
        Some(Some(MemoryScope::Private)) => ScopeArm::OwnerPrivate,
        // Visible to every authenticated caller, regardless of namespace.
        Some(Some(MemoryScope::Collective)) => ScopeArm::Broad,
        // #1921 — subtree-restricted: the memory's namespace must fall
        // within the caller's team / unit / org ancestor. `caller` is the
        // agent id, which IS the agent's namespace prefix. A missing
        // ancestor (the caller's namespace is too shallow, or `caller` is
        // a synthetic `anonymous:req-…` id with no `/`) → deny.
        Some(Some(MemoryScope::Team)) => ScopeArm::Subtree(1),
        Some(Some(MemoryScope::Unit)) => ScopeArm::Subtree(2),
        Some(Some(MemoryScope::Org)) => ScopeArm::Subtree(3),
    }
}

/// #8850 — the most restrictive scope among `rows`, for a row DERIVED from
/// them (a curator reflection, a summary).
///
/// Ranked through [`classify_scope`], so an absent key or an unrecognised
/// token counts as `private` exactly as the read path treats it:
/// `private` < `team` < `unit` < `org` < `collective` (and the closed legacy
/// broad set). A derived row stamped with this scope is never readable by a
/// principal who could not read every one of its sources in the same
/// namespace. An empty slice yields `private`, the fail-closed default.
#[must_use]
pub fn narrowest_scope(rows: &[Memory]) -> crate::models::namespace::MemoryScope {
    use crate::models::namespace::MemoryScope;
    /// Breadth rank of a classified arm; lower is narrower.
    fn breadth(arm: ScopeArm) -> usize {
        match arm {
            ScopeArm::OwnerPrivate => 0,
            ScopeArm::Subtree(ancestor_idx) => ancestor_idx,
            ScopeArm::Broad => usize::MAX,
        }
    }
    let narrowest = rows
        .iter()
        .map(|m| classify_scope(&m.id, &m.namespace, &m.metadata))
        .min_by_key(|arm| breadth(*arm));
    match narrowest {
        None | Some(ScopeArm::OwnerPrivate) => MemoryScope::Private,
        Some(ScopeArm::Subtree(1)) => MemoryScope::Team,
        Some(ScopeArm::Subtree(2)) => MemoryScope::Unit,
        Some(ScopeArm::Subtree(3)) => MemoryScope::Org,
        // `classify_scope` only yields subtree indexes 1..=3; any other
        // index is treated as the fail-closed default.
        Some(ScopeArm::Subtree(_)) => MemoryScope::Private,
        Some(ScopeArm::Broad) => MemoryScope::Collective,
    }
}

/// #3386 — visibility for a read surface that carries BOTH an enforced caller
/// and a caller-supplied **#151 scope agent** (`as_agent`).
///
/// This is the in-process twin of what the SQL `visibility_clause`
/// (`crate::storage::visibility_clause`) already does for `memory_search` and
/// `db::list_by_source_uri`, and the split is load-bearing:
///
/// - the `team` / `unit` / `org` SUBTREE arms are keyed on `as_agent` — that is
///   what "evaluate scope visibility AS this agent" means, and it is what the
///   SQL prefixes computed from `as_agent` bind;
/// - the owner-keyed PRIVATE arm stays keyed on the IDENTIFIED `caller`
///   (`AI_MEMORY_AGENT_ID`), and FAILS CLOSED when there is none — the SQL arm
///   binds the caller separately, so `caller IS NULL` yields no private rows.
///
/// Keying the private arm on `as_agent` instead would let a self-asserted wire
/// value unlock another principal's private rows on any surface whose baseline
/// is fail-closed. Callers combine this with `is_visible_to_caller` for the
/// enforced caller, so the result can only ever be NARROWER than either gate
/// alone.
#[must_use]
pub fn is_visible_to_scope_agent(mem: &Memory, as_agent: &str, caller: Option<&str>) -> bool {
    match classify_scope(&mem.id, &mem.namespace, &mem.metadata) {
        ScopeArm::OwnerPrivate => {
            caller.is_some_and(|c| private_visible(&mem.namespace, &mem.metadata, c))
        }
        ScopeArm::Broad => true,
        ScopeArm::Subtree(ancestor_idx) => {
            scope_subtree_visible(&mem.namespace, as_agent, ancestor_idx)
        }
    }
}

/// Owner / inbox-target check for a `scope=private` (or default) row.
///
/// #9356 (v1.0.0, security) — a blank caller (empty or whitespace only) is no
/// principal and never matches. An absent owner / target defaults to `""`
/// below, so without this guard caller `""` was the owner of every row whose
/// `agent_id` is missing and the target of every row with no target agent.
/// Fail closed: a blank caller sees no `scope=private` row on any surface that
/// routes through this SSOT. PostgreSQL filters in SQL where an absent key is
/// NULL and never equals `''`, so this aligns SQLite and the in-process
/// re-checks with it.
pub(super) fn private_visible(namespace: &str, metadata: &serde_json::Value, caller: &str) -> bool {
    if caller.trim().is_empty() {
        return false;
    }
    let owner = metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if owner == caller {
        return true;
    }
    let target = metadata
        .get(crate::META_KEY_TARGET_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    target == caller
        || (namespace.strip_prefix(crate::LEGACY_INBOX_NAMESPACE_PREFIX) == Some(caller)
            && !metadata
                .as_object()
                .is_some_and(|m| m.contains_key(crate::META_KEY_TARGET_AGENT_ID))
            && metadata
                .get(crate::META_KEY_RECIPIENT_AGENT_ID)
                .and_then(serde_json::Value::as_str)
                == Some(caller))
}

/// #1921 — subtree gate for `team` / `unit` / `org` scope. `ancestor_idx`
/// selects the caller's team (1), unit (2), or org (3) namespace ancestor
/// (index 0 is the caller's own namespace / private position). The memory
/// is visible iff its namespace equals, or is nested under, that ancestor.
/// Mirrors `crate::storage::is_visible` + `matches_subtree` exactly.
pub(super) fn scope_subtree_visible(namespace: &str, caller: &str, ancestor_idx: usize) -> bool {
    let ancestors = crate::models::namespace_ancestors(caller);
    let Some(prefix) = ancestors.get(ancestor_idx) else {
        return false;
    };
    namespace_subtree_contains(prefix, namespace)
}

/// #1921 — the subtree containment test, as ONE definition.
///
/// `namespace` falls inside `prefix` iff it IS `prefix` or is nested under it.
/// The `/` in the descendant arm is what stops `acme/eng` from matching
/// `acme/engineering`; a bare `starts_with` there would silently widen every
/// `team` / `unit` / `org` scope to any namespace sharing a leading substring.
///
/// [`scope_subtree_visible`], `crate::storage::matches_subtree` and the
/// wake-hub topic derivation ([`namespace_read_scope_admits`]) all route
/// through this, so the three can never drift — the #951 rule this module
/// opens with. Semantics are BYTE-IDENTICAL to the two expressions it
/// replaces.
#[must_use]
pub fn namespace_subtree_contains(prefix: &str, namespace: &str) -> bool {
    namespace == prefix || namespace.starts_with(&format!("{prefix}/"))
}

/// v1.0.0 [#3505](https://github.com/alphaonedev/ai-memory-mcp/issues/3505) —
/// how many #1921 ancestor prefixes a namespace read scope spans:
/// `team`, `unit`, `org`.
///
/// Named because two places must agree on it and neither may guess: this
/// derivation, and the wake-hub snapshot ceiling
/// (`crate::wake_hub::limits::MAX_READABLE_PREFIXES`, which is DEFINED as this
/// const). A hub bound that could disagree with the derivation would refuse a
/// set the store itself considers legitimate.
pub const NAMESPACE_READ_SCOPE_DEPTH: usize = 3;

/// v1.0.0 [#3505](https://github.com/alphaonedev/ai-memory-mcp/issues/3505) —
/// the #1921 `team` / `unit` / `org` prefixes `caller` reads at.
///
/// EXACTLY `crate::storage::compute_visibility_prefixes` indices 1, 2 and 3 —
/// the caller's parent, grandparent and great-grandparent namespaces. Index 0
/// (the caller's OWN namespace) is deliberately absent: the scope at that
/// position is `private`, which is OWNER-keyed (#1720), not namespace-keyed,
/// so it proves nothing about a namespace AS A WHOLE. A caller id with no `/`
/// yields an EMPTY set, which is the fail-closed answer.
///
/// At most [`NAMESPACE_READ_SCOPE_DEPTH`] entries, ALWAYS — the set is a
/// property of the caller's own id, never of how many namespaces the corpus
/// happens to hold, so deriving it is O(1) and can never grow with the store.
#[must_use]
pub fn namespace_read_scope_prefixes(caller: &str) -> Vec<String> {
    crate::models::namespace_ancestors(caller)
        .into_iter()
        .skip(1)
        .take(NAMESPACE_READ_SCOPE_DEPTH)
        .filter(|prefix| !prefix.is_empty())
        .collect()
}

/// v1.0.0 [#3505](https://github.com/alphaonedev/ai-memory-mcp/issues/3505) —
/// may `caller` read `namespace` AS A NAMESPACE?
///
/// This is the namespace-LEVEL question, distinct from the row-level
/// `is_visible_to_caller`: it answers "does this caller hold a read scope
/// over this namespace", never "may this caller read this row". It is what the
/// wake hub's topic derivation needs, because a wake topic addresses a
/// namespace rather than a row.
///
/// Two gates, both the ones the store already applies:
///
/// 1. **#3348** — a SUBSTRATE-owned namespace is never admitted. Those rows
///    are bookkeeping the substrate writes on one agent's behalf, reachable
///    only by EXPLICITLY naming the namespace ([`is_readable_on_query`]), so a
///    namespace-level read scope over them does not exist. The wake hub keeps
///    its own separate, unconditional own-inbox proof.
/// 2. **#1921** — the namespace must fall inside one of the caller's
///    [`namespace_read_scope_prefixes`].
#[must_use]
pub fn namespace_read_scope_admits(caller: &str, namespace: &str) -> bool {
    if namespace.is_empty() || is_substrate_namespace(namespace) {
        return false;
    }
    namespace_read_scope_prefixes(caller)
        .iter()
        .any(|prefix| namespace_subtree_contains(prefix, namespace))
}

/// #1786 — ownership predicate for MUTATION gating (delete / update / promote /
/// link). Returns `true` when `caller` may MUTATE `mem`. This is the canonical
/// twin of the HTTP `handlers::parity::require_caller_owns_memory` gate, lifted
/// here so the MCP mutation surface (which calls raw `db::*` and historically
/// skipped the owner check that HTTP + the postgres SAL enforce) inherits the
/// IDENTICAL semantics:
///
///   * a SELF-OWNED row (`agent_id == caller`) is mutable;
///   * the `daemon` principal bypasses (curator / internal);
///   * when `allow_inbox`, the inbox recipient (`target_agent_id == caller`)
///     of a row that is NOT unstamped may mutate (mirrors the HTTP delete-side
///     `allow_inbox=true`);
///   * an UNSTAMPED row (missing / null / `""` `agent_id` — the ONE
///     definition in [`crate::identity::owner_stamp::OwnerStamp`], #3124) is
///     decided by [`crate::identity::owner_stamp::admit_unstamped`]: admitted
///     with a WARN + counter under `AI_MEMORY_UNSTAMPED_MUTATION=warn` (the
///     default, the pre-#3124 outcome of every sqlite funnel), refused under
///     `refuse`;
///   * a MALFORMED (non-string) `agent_id` is never matched and never admitted
///     as unstamped (pre-#3124 the `as_str()` read treated it as unstamped and
///     mutable by anyone).
///
/// Every other row — one owned by a DIFFERENT, named agent — is refused.
/// `site` labels the funnel on the #3124 observability counter. NOTE:
/// `agent_id` is a CLAIMED identity, so this gate's strength is bounded by
/// caller attestation (#48) — it closes the unstamped/cross-id gap, not
/// impersonation by a caller who claims the owner's id.
#[must_use]
pub fn caller_owns_for_mutation(
    mem: &Memory,
    caller: &str,
    allow_inbox: bool,
    site: crate::identity::owner_stamp::MutationSite,
) -> bool {
    if caller == crate::identity::sentinels::DAEMON_PRINCIPAL {
        return true;
    }
    crate::identity::owner_stamp::metadata_admits_mutation(
        &mem.metadata,
        &mem.id,
        caller,
        allow_inbox,
        site,
    )
}

// ---------------------------------------------------------------------------
// #3176 / #3758 — the namespace-standard mutation gate (SET and CLEAR)
// ---------------------------------------------------------------------------

/// #3176 — a namespace's three-state standard BINDING, as read by ONE reader
/// per backend (`storage::namespace_standard_binding` on sqlite, the
/// in-transaction read in `PostgresStore`) and judged by ONE predicate
/// ([`namespace_standard_mutation_admission`]).
///
/// Keeping row-presence and owner-nullness SEPARABLE is load-bearing
/// (#2704-F2): collapsing them makes an UNOWNED standard look UNRESOLVABLE
/// and refuses a clear that must be allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamespaceStandardBinding {
    /// No `namespace_meta` row for this namespace at all. There is no
    /// governance binding to disarm, so the DELETE is a no-op and the gate
    /// does not apply on either backend.
    NoMetaRow,
    /// A `namespace_meta` row exists AND its `standard_id` resolves to a live
    /// memory. The payload is that memory's `metadata.agent_id`; `None` means
    /// the key is absent or SQL-NULL (an UNOWNED standard).
    Resolved(Option<String>),
    /// A `namespace_meta` row exists but its `standard_id` is SEVERED (NULL,
    /// #2503) or DANGLING (points at no surviving row) — the bound standard
    /// is unresolvable.
    Unresolvable,
}

/// #3758 — which namespace-standard mutation the shared gate is deciding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceStandardOp {
    /// `set_namespace_standard`: REPLACE (or first-bind) the namespace's
    /// standard.
    Set,
    /// `clear_namespace_standard`: DELETE the binding.
    Clear,
}

impl NamespaceStandardOp {
    /// The audit / `PermissionDenied.action` tag.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Set => crate::OP_SET_NAMESPACE_STANDARD,
            Self::Clear => crate::OP_CLEAR_NAMESPACE_STANDARD,
        }
    }
}

/// Why [`namespace_standard_mutation_admission`] refused. The rendering (the
/// SSOT reason strings, the HTTP shape) belongs to the funnel, not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceStandardRefusal {
    /// The standard currently bound is owned by a different named principal.
    NotOwner,
    /// CLEAR on a severed / dangling binding (#2545, fail-closed).
    Unresolvable,
}

/// #3176 / #3758 — the ONE authorization decision for mutating a namespace's
/// standard binding, SET and CLEAR alike, on both adapters and on the MCP /
/// HTTP funnels that hold the sqlite connection directly.
///
/// Clearing a namespace's standard REVERTS the namespace to permissive
/// allow-on-silence; REPLACING it rewrites the governance policy gating every
/// delete/write/promote into that namespace with a policy of the caller's
/// choosing (#3758 — the SET funnels used to authorize only the memory being
/// bound, never the standard CURRENTLY bound, so any caller could overwrite
/// another tenant's policy while being refused to clear it). Both are gated on
/// the owner of the standard currently bound (#1777).
///
/// * `bypass` contexts (admin/operator surfaces, the daemon principal) skip
///   the gate, the same exemption the SAL scope=private read filter takes.
/// * An UNOWNED standard (`agent_id` absent, empty, or the `system`
///   sentinel) is the documented unowned-PASS: a legacy / federated /
///   pre-#929 standard stays mutable by its namespace's operators.
/// * An UNRESOLVABLE binding (severed / dangling pointer, #2503) is refused
///   for CLEAR (fail-closed, #2545 — nothing verifiable owns it) and ALLOWED
///   for SET: re-pointing is the documented REPAIR path the clear refusal
///   itself names ("re-point the standard with
///   `memory_namespace_set_standard` first, then clear"), and a severed
///   pointer has no owner to disclose or protect.
///
/// The refusal names NEITHER the caller NOR the owner (#3407 / #3426): the
/// owner goes to the authz trace HERE, once, and the reason rendered to the
/// caller is the bare SSOT const.
///
/// # Errors
///
/// [`NamespaceStandardRefusal`].
pub fn namespace_standard_mutation_admission(
    caller: &str,
    bypass: bool,
    namespace: &str,
    binding: &NamespaceStandardBinding,
    op: NamespaceStandardOp,
) -> Result<(), NamespaceStandardRefusal> {
    if bypass {
        return Ok(());
    }
    match binding {
        // Nothing bound → nothing to disarm or replace.
        NamespaceStandardBinding::NoMetaRow => Ok(()),
        // Row exists with a NAMED owner that is not the caller → refuse.
        NamespaceStandardBinding::Resolved(Some(owner))
            if !owner.is_empty()
                && owner != crate::identity::sentinels::SYSTEM_PRINCIPAL
                && owner != caller =>
        {
            tracing::warn!(
                target: crate::handlers::AUTHZ_TRACE_TARGET,
                "namespace-standard owner-gate refusal: {} on {namespace}: caller {caller} != owner {owner}",
                op.label()
            );
            Err(NamespaceStandardRefusal::NotOwner)
        }
        // Caller owns it, or it is unowned (absent / empty / `system`) → ALLOW.
        NamespaceStandardBinding::Resolved(_) => Ok(()),
        // Severed or dangling: SET is the repair path; CLEAR fails closed (#2545).
        NamespaceStandardBinding::Unresolvable => match op {
            NamespaceStandardOp::Set => Ok(()),
            NamespaceStandardOp::Clear => Err(NamespaceStandardRefusal::Unresolvable),
        },
    }
}
