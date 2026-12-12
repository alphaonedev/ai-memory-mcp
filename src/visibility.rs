// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 #951 (Track A QC sweep, 2026-05-20) — single canonical
//! `is_visible_to_caller` helper, available on both `sal` and
//! non-sal builds.
//!
//! Pre-#951 the same visibility check was inlined / duplicated in
//! at least 3 sites:
//! - `src/store/mod.rs::is_visible_to_caller` (sal-gated; canonical)
//! - `src/handlers/memories_query.rs::is_visible_to_caller`
//!   (handler-local duplicate; DRIFT — missing the
//!   `metadata.target_agent_id` inbox carve-out)
//! - `src/handlers/memories.rs::get_memory` (inline gate per #927;
//!   couldn't import the canonical version because `crate::store`
//!   is `#[cfg(feature = "sal")]`-gated)
//!
//! Moving the helper here (not gated) lets the sqlite-only build,
//! the sal-only build, and the sal-postgres build all share the
//! same predicate so future scope semantics can change once and
//! land everywhere.
//!
//! Semantics (load-bearing — DO NOT drift):
//!   `is_visible_to_caller(mem, caller)` returns true iff the memory's
//!   `metadata.scope` grants `caller` (an agent id, which IS the agent's
//!   namespace prefix per `src/identity/mod.rs`) visibility:
//!     - `collective` scope → visible to every caller;
//!     - `team` / `unit` / `org` scope → visible ONLY when the memory's
//!       namespace falls within the caller's team / unit / org subtree
//!       (`#1921`, CWE-863 — pre-fix these were treated as
//!       world-readable, leaking every non-private row cross-tenant on
//!       the list/get/kg paths that use this predicate as the sole scope
//!       gate);
//!     - `private` scope (also the default for rows without the field,
//!       per the CLAUDE.md NHI contract) → visible iff
//!       `metadata.agent_id == caller` (owner) OR
//!       `metadata.target_agent_id == caller` (inbox carve-out: the
//!       sender stamps `target_agent_id` on a private-by-default
//!       `_inbox/<recipient>` row so the recipient can read their own
//!       inbox even though the row is scope=private under the sender's
//!       ownership);
//!     - the CLOSED legacy/internal token set [`LEGACY_BROAD_SCOPES`]
//!       (currently exactly `"shared"`) → visible (broadly). This is the
//!       documented shareable-shape posture the federation projection
//!       lane relies on (`#948` / `#978` — a `scope=shared` row projects
//!       to any allowlisted peer) and the marker the substrate itself
//!       stamps on `_standard:<ns>` governance-policy placeholder rows;
//!     - **#2633** — any OTHER unrecognised token (a typo: `"privat"`,
//!       `"sharedd"`, `"Private"`) → treated exactly as an ABSENT scope
//!       key, i.e. owner-keyed private. Pre-#2633 this arm returned
//!       `true` unconditionally, so a one-character misspelling made a
//!       row world-readable while the correctly-spelled `"private"` and
//!       the ABSENT key both kept it owner-only — one character apart,
//!       opposite postures.
//!
//! #1921 scope note: the private-owner fix (#1720) and the
//! collective broad-visibility semantics are unchanged; the #1921
//! behavioural change was that team/unit/org became subtree-restricted
//! (was: world-readable). #2633 additionally narrows the unrecognised-token
//! arm to the absent-key default.

use crate::models::Memory;

/// #2633 — the CLOSED set of scope tokens that are NOT members of
/// [`crate::models::namespace::MemoryScope`] but ARE still honoured as
/// broadly-visible on the in-process read path.
///
/// **Why a const slice here rather than a sixth `MemoryScope` variant.**
/// A 3x3 adversarial vote (9 lenses, `4d3ea1c5` protocol; Q1 Option B,
/// 8-1) rejected reifying `shared` as an enum variant because
/// [`crate::models::namespace::MemoryScope::from_str`] is NOT
/// visibility-private — `crate::governance::refusal::required_scope_refusal`
/// funnels through it and coerces an unparseable token to `Private`, so a
/// parsing `Shared` variant flips every `scope:"shared"` write from
/// SATISFYING a `required_scope = private` policy to being REFUSED by it.
/// The rows that carry `scope:"shared"` are the `_standard:<ns>`
/// governance-policy placeholders (`crate::handlers::hook_subscribers`
/// first-write + ownership-restamp, and `crate::mcp::tools::namespace`
/// set-standard restamp), i.e. the policy CARRIER itself — so the enum
/// route bricks `set_standard` in exactly the namespaces that pin a
/// required scope. It would also make `"shared"` serde-reachable as a
/// `CorePolicy::required_scope` value, widening a v1.0.0 public contract.
///
/// Keeping the legacy token out of the enum confines this defect's fix to
/// the read predicate that actually has it, changes ZERO SSOT pins
/// (`MemoryScope::COUNT`, `all()`, `all_strs()`, `VALID_SCOPES` and the
/// "5 visibility scopes" docs narrative all stay as-is), and leaves
/// `crate::storage::is_visible` + the SQL `visibility_clause` byte-identical.
///
/// **This is still a closed set** — that is the whole point of #2633. The
/// catch-all below it denies (falls back to owner-keyed private); only the
/// tokens enumerated here are honoured broadly.
pub const LEGACY_BROAD_SCOPES: &[&str] = &["shared"];

/// `true` when `scope` is a member of the closed [`LEGACY_BROAD_SCOPES`] set.
#[must_use]
pub fn is_legacy_broad_scope(scope: &str) -> bool {
    LEGACY_BROAD_SCOPES.contains(&scope)
}

/// Returns `true` when the caller is entitled to see the memory.
///
/// Per #951 this is the **single canonical** implementation — every
/// handler, MCP tool, and SAL adapter that needs an in-process
/// visibility check should call this rather than re-implementing
/// the predicate. Drift between copies is a real defect (the
/// pre-#951 inline copy in `handlers/memories_query.rs` was missing
/// the inbox carve-out, which would have surfaced the day a private
/// inbox row hit a list+filter path).
///
/// v1.0.0 #3549 (ruling 2 of the #3581 3×3 vote) — RETIRED as a public
/// predicate: every read/list funnel calls [`is_readable_on_query`], which
/// composes this owner/scope predicate with the #3348 substrate-namespace
/// ambient gate. The structural pin in
/// `tests/authority_boundary_structural_3549.rs` asserts no production call
/// site outside this module. Private on purpose — not `pub(crate)` — so the
/// day someone needs the bare predicate they land here and read why.
#[must_use]
fn is_visible_to_caller(mem: &Memory, caller: &str) -> bool {
    is_visible_by_fields(&mem.id, &mem.namespace, &mem.metadata, caller)
}

/// #2633 — the field-level form of `is_visible_to_caller`, for the one call
/// site that holds a row's `(id, namespace, metadata)` but not a full
/// [`Memory`]: the postgres `find_paths` path-traversal filter, which reads
/// `SELECT id, namespace, metadata` per graph node.
///
/// That site previously carried an INLINE re-implementation
/// (`if scope != "private" { true } else { owner == caller }`) whose comment
/// claimed parity with this predicate. It had drifted twice: it never received
/// the #1921 subtree restriction (so `team` / `unit` / `org` rows were
/// world-readable on the postgres kg path long after every other read path was
/// narrowed), and it carried the #2633 "unknown ⇒ widest posture" widening.
/// Routing it through this function converges it — which is the #951 rule the
/// module doc opens with: drift between copies of this predicate is a real
/// defect, and a copy that only LOOKS canonical is the worst kind.
///
/// `id` is used only for the unrecognised-token WARN.
#[must_use]
pub fn is_visible_by_fields(
    id: &str,
    namespace: &str,
    metadata: &serde_json::Value,
    caller: &str,
) -> bool {
    // #1921 (CWE-863, tenant-isolation) — enforce the scope hierarchy so
    // team/unit/org memories are visible ONLY to callers in the matching
    // namespace SUBTREE, instead of the pre-fix `scope != "private" =>
    // return true` short-circuit that treated team/unit/org as world-
    // readable. This is the SOLE scope gate on the list/get/kg paths that
    // never invoke the SQL `visibility_clause`, so the leak was a full-
    // content cross-tenant disclosure of every team/unit/org row in a
    // victim's subtree.
    //
    // The change is SURGICAL — only the team/unit/org arms move from
    // "always true" to a `matches_subtree` check (mirroring
    // `crate::storage::is_visible`). `collective` stays world-readable (it
    // is DESIGNED that way), and `private` stays owner-keyed (#1720).
    //
    // #2633 (CWE-863, FBL-14) — the unrecognised-token arm below was
    // `Some(None) => true`: "present but unknown ⇒ WIDEST posture". Any
    // writer who could put an arbitrary string into `metadata.scope`,
    // INCLUDING BY TYPO (`"privat"`, `"sharedd"`, `"Private"`), made the
    // row world-readable on every non-SQL read path — and on postgres this
    // predicate is the ONLY scope gate (`PostgresStore` has no SQL
    // `visibility_clause`; it filters in Rust through this function). A row
    // with NO scope key defaulted to private and a row with a MISSPELLED
    // one was public: one character apart, opposite postures.
    //
    // The house rule is the opposite — an unrecognised token takes the
    // NARROWEST posture (`receive_auth::env_flag_default_on` keeps the
    // secure default; `AI_MEMORY_INFERENCE_EGRESS` WARNs and fails closed
    // to `deny` on a typo). The arm is now a CLOSED set: the legitimate
    // `#948`/`#978` federation shareable token stays broadly visible via
    // `LEGACY_BROAD_SCOPES`, and everything else falls through to the
    // ABSENT-key default.
    //
    // Disposition is `private_visible`, NOT a bare `false`: the narrowest
    // posture that closes the cross-tenant hole still lets the row's OWN
    // owner (and an inbox target) read it, so a typo costs the writer a
    // warning and their row's reach — never access to their own data.
    // Fail-closed to `false` would make a misspelled row unreachable by
    // anyone, including the one principal who can fix it.
    match classify_scope(id, namespace, metadata) {
        ScopeArm::OwnerPrivate => private_visible(namespace, metadata, caller),
        ScopeArm::Broad => true,
        ScopeArm::Subtree(ancestor_idx) => scope_subtree_visible(namespace, caller, ancestor_idx),
    }
}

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
fn classify_scope(id: &str, namespace: &str, metadata: &serde_json::Value) -> ScopeArm {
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
fn private_visible(namespace: &str, metadata: &serde_json::Value, caller: &str) -> bool {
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
fn scope_subtree_visible(namespace: &str, caller: &str, ancestor_idx: usize) -> bool {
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

/// #8753 / #8754 — what a derived operation does with a source row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedSourceUse {
    /// The body only feeds a prompt or a derived record the caller receives
    /// (`memory_persona_generate`): read visibility is the whole decision.
    Read,
    /// The operation also changes or re-owns the source (`memory_atomise`
    /// archives it and stamps the caller on the atoms): the caller must
    /// additionally own it, judged by [`caller_owns_for_mutation`] at `site`.
    Mutate(crate::identity::owner_stamp::MutationSite),
}

/// #8753 / #8754 — why [`admit_derived_source`] refused a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedSourceDenial {
    /// `memory_get` would not show this row to the caller. Render it exactly
    /// like an absent id, so the refusal is not a presence oracle.
    Hidden,
    /// The caller can read the row but does not own it, and the use mutates.
    NotOwned,
}

/// #8753 / #8754 — THE admission decision for a row that a derived operation
/// (atomise, persona generation, any LLM-backed pass run for a caller) is
/// about to use as SOURCE material. It must run on the loaded row BEFORE the
/// body reaches a prompt or a derived record.
///
/// The read half is byte-for-byte `memory_get`'s decision
/// (`mcp::tools::get::mask_invisible` routes through this function, so the two
/// cannot drift, #951): [`is_readable_on_query`] with the row's OWN namespace
/// as the requested one, and `caller == None` as the documented single-tenant
/// trust-all posture. A [`DerivedSourceUse::Mutate`] use additionally requires
/// [`caller_owns_for_mutation`] (no inbox admission); `None` stays trust-all
/// there too, matching every other `None`-caller mutation funnel.
///
/// `agent_id` is a CLAIMED identity (see the module doc): this gate binds the
/// operation to whatever principal the surface resolved, nothing stronger.
///
/// # Errors
/// [`DerivedSourceDenial::Hidden`] when the caller cannot read the row;
/// [`DerivedSourceDenial::NotOwned`] when it can read but not mutate it.
pub fn admit_derived_source(
    mem: &Memory,
    caller: Option<&str>,
    use_: DerivedSourceUse,
) -> Result<(), DerivedSourceDenial> {
    let Some(c) = caller else {
        return Ok(());
    };
    if !is_readable_on_query(mem, Some(c), Some(mem.namespace.as_str())) {
        return Err(DerivedSourceDenial::Hidden);
    }
    match use_ {
        DerivedSourceUse::Read => Ok(()),
        DerivedSourceUse::Mutate(site) if caller_owns_for_mutation(mem, c, false, site) => Ok(()),
        DerivedSourceUse::Mutate(_) => Err(DerivedSourceDenial::NotOwned),
    }
}

/// v1.0.0 #3124 — the PRE-#3124 ownership predicate, kept verbatim for the ONE
/// read-side consumer (`storage::archive_row_readable`, #3382), which reuses an
/// ownership check to scope archive LISTINGS. Reads are not mutations: the
/// `AI_MEMORY_UNSTAMPED_MUTATION` knob deliberately does not change which
/// archived rows a caller can SEE, so this stays side-effect free (no WARN, no
/// counter) and keeps the legacy semantics exactly. Never use it to admit a
/// write — [`caller_owns_for_mutation`] is the mutation gate.
#[must_use]
pub fn legacy_owner_admits_read(mem: &Memory, caller: &str, allow_inbox: bool) -> bool {
    let owner = mem
        .metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if owner.is_empty() || owner == caller || caller == crate::identity::sentinels::DAEMON_PRINCIPAL
    {
        return true;
    }
    if allow_inbox {
        let target = mem
            .metadata
            .get(crate::META_KEY_TARGET_AGENT_ID)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !target.is_empty() && target == caller {
            return true;
        }
    }
    false
}

/// #3730 — RETENTION POLICY of `delete` for a row in the agent inbox.
///
/// `delete` means one thing on every surface: remove the row from the
/// caller's view. Whether the substrate RETAINS a copy is a retention policy,
/// and retention already varies by namespace. This predicate is the single
/// definition of the inbox's policy: a message in a substrate-owned inbox
/// namespace (`_inbox/<agent>`, legacy `_messages/<agent>`) is ARCHIVED on
/// delete (`archive_reason = "delete"`, restorable, listed by
/// `memory_archive_list`) instead of erased, on every funnel — MCP
/// `memory_delete`, HTTP `DELETE /api/v1/memories/{id}`, both SAL stores.
/// The CLI `delete` was already archive-first for every row (#3012); its
/// `--hard` still erases, and says so on an inbox row.
///
/// Why: the inbox is a queue the recipient drains by deleting what it has
/// handled (there is no read marker — `access_count` counts touches, never
/// handling). A drain that erased by default would destroy the record of what
/// the agent was told as the normal path. Every OTHER namespace keeps its
/// erasure semantics; widening this policy product-wide is a separate
/// decision (a customer who deletes IN ORDER TO ERASE is owed one), tracked
/// for v1.0.1, not a ride on this predicate.
#[must_use]
pub fn inbox_delete_retains(namespace: &str) -> bool {
    namespace.starts_with(crate::INBOX_NAMESPACE_PREFIX)
        || namespace.starts_with(crate::LEGACY_INBOX_NAMESPACE_PREFIX)
}

/// v1.0.0 #3348 — SUBSTRATE-OWNED namespace prefixes. Rows here are written by
/// the substrate itself on behalf of a specific agent (a message delivered to
/// one recipient, a registry entry, a curator self-report) — they are
/// bookkeeping, never a caller's own knowledge.
///
/// The list is CLOSED and lives here, in the visibility SSOT, rather than being
/// re-derived per read surface: #3348 was reported because `recall`, `search`
/// and `boot` each made their own decision and all three defaulted to "return
/// everything". One predicate means a new read surface inherits the posture
/// instead of re-litigating it.
///
/// Deliberately EXCLUDED: `_shared/<from>-><to>`. That is the `ai-memory share`
/// DELIVERY destination — a user-facing feature whose whole point is that the
/// recipient recalls the row ambiently. Confining it is a separate question from
/// #3348 (which is about substrate bookkeeping leaking), and silently breaking
/// `share` to close an unreported hole would be the wrong trade.
pub const SUBSTRATE_NAMESPACE_PREFIXES: &[&str] = &[
    crate::LEGACY_INBOX_NAMESPACE_PREFIX,
    "_inbox/",
    "_curator/",
    "_subscriptions/",
    "_standard:",
];

/// v1.0.0 #3348 — substrate-owned namespaces with no trailing separator.
pub const SUBSTRATE_NAMESPACES_EXACT: &[&str] = &["_agents", "_agent_sessions", "_standards"];

/// v1.0.0 #3345 — every entry of the two substrate lists must be safe to
/// splice into a SQL string literal, because [`SQL_AND_NOT_SUBSTRATE`] builds
/// its predicate from them at process start. The lists are compile-time
/// constants (no caller ever extends them at runtime), so this is checked
/// STRUCTURALLY at compile time rather than defended against at query time:
/// a future entry carrying a quote, a backslash, or a `%`/`_` LIKE
/// metacharacter fails the build instead of emitting malformed — or silently
/// over-matching — SQL on both backends (ERRORS-09: make the illegal state
/// unrepresentable rather than validated).
///
/// The allowed alphabet is exactly what the current namespaces use: ASCII
/// alphanumerics plus `_ / : - .`.
const fn substrate_entries_are_sql_literal_safe(list: &[&str]) -> bool {
    let mut i = 0;
    while i < list.len() {
        let bytes = list[i].as_bytes();
        if bytes.is_empty() {
            return false;
        }
        let mut j = 0;
        while j < bytes.len() {
            let c = bytes[j];
            if !(c.is_ascii_alphanumeric()
                || c == b'_'
                || c == b'/'
                || c == b':'
                || c == b'-'
                || c == b'.')
            {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    substrate_entries_are_sql_literal_safe(SUBSTRATE_NAMESPACE_PREFIXES),
    "SUBSTRATE_NAMESPACE_PREFIXES entry is not safe to splice into SQL (#3345)"
);
const _: () = assert!(
    substrate_entries_are_sql_literal_safe(SUBSTRATE_NAMESPACES_EXACT),
    "SUBSTRATE_NAMESPACES_EXACT entry is not safe to splice into SQL (#3345)"
);

/// The unqualified column every [`SQL_AND_NOT_SUBSTRATE`] call site selects
/// from (`memories.namespace`, never aliased at these sites).
pub const SQL_NAMESPACE_COLUMN: &str = "namespace";

/// v1.0.0 #3345 — the SQL form of [`is_substrate_namespace`], as a trailing
/// ` AND NOT (...)` fragment over an unqualified `namespace` column.
///
/// ## Why a SQL twin of a Rust predicate exists at all
///
/// #3348 withheld substrate rows from every ambient READ. It could do that in
/// Rust because every read funnel materialises its rows first. The embedding
/// backfill cannot: it is a `SELECT ... WHERE embedding IS NULL LIMIT n` whose
/// whole job is to choose which rows to spend money on, so a Rust-side filter
/// applied after the scan would still hand the substrate rows to the embedder
/// on the next page — the posture has to be IN the predicate, and therefore in
/// SQL.
///
/// Derived from the SAME two const lists [`is_substrate_namespace`] reads, so
/// a namespace added to the substrate SSOT inherits the no-embed posture with
/// no second list to keep in sync. The compile-time
/// [`substrate_entries_are_sql_literal_safe`] assertions above are what make
/// the splice sound.
///
/// ## Portability
///
/// `substr(col, 1, n)` and `IN (...)` are the intersection of SQLite and
/// PostgreSQL, so ONE fragment serves both backends. Deliberately NOT
/// `LIKE '_curator/%'`: `_` is a single-character LIKE WILDCARD in both
/// engines, so the obvious spelling would also match `Xcurator/…` — the exact
/// class of silent over-match that would withhold an ordinary caller namespace
/// from the embedder and quietly degrade that caller's recall.
///
/// ## Sargability
///
/// The fragment is a function-of-column predicate and therefore not index-
/// seekable, by design: it is always ANDed onto an already-selective
/// `embedding IS NULL` scan whose result set is exactly what it shrinks. The
/// cost it adds is one `substr` per candidate row; the cost it removes is a
/// paid embedding call per substrate row.
pub static SQL_AND_NOT_SUBSTRATE: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| substrate_exclusion_sql(SQL_NAMESPACE_COLUMN));

/// v1.0.0 #3345 — the POSITIVE SQL twin of [`is_substrate_namespace`]: a bare
/// boolean expression over an unqualified `namespace` column, true exactly for
/// the rows that predicate accepts. [`SQL_AND_NOT_SUBSTRATE`] is its negation;
/// the count surfaces (`stats.substrate`) use it directly, so "hidden from the
/// embedder" and "counted as substrate" can never describe different row sets.
pub static SQL_IS_SUBSTRATE: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| substrate_match_sql(SQL_NAMESPACE_COLUMN));

/// v1.0.0 #3345 — build the substrate-matching boolean expression for
/// `column`. Public for the truth-table tests and for any future call site
/// that qualifies the column differently; production reads the cached
/// [`SQL_IS_SUBSTRATE`] / [`SQL_AND_NOT_SUBSTRATE`].
#[must_use]
pub fn substrate_match_sql(column: &str) -> String {
    let exact = SUBSTRATE_NAMESPACES_EXACT
        .iter()
        .map(|ns| format!("'{ns}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut clauses = Vec::with_capacity(SUBSTRATE_NAMESPACE_PREFIXES.len() + 1);
    clauses.push(format!("{column} IN ({exact})"));
    for prefix in SUBSTRATE_NAMESPACE_PREFIXES {
        clauses.push(format!(
            "substr({column}, 1, {len}) = '{prefix}'",
            len = prefix.len()
        ));
    }
    clauses.join(" OR ")
}

/// v1.0.0 #3345 — build the ` AND NOT (...)` substrate-exclusion fragment for
/// `column`, as the negation of [`substrate_match_sql`].
#[must_use]
pub fn substrate_exclusion_sql(column: &str) -> String {
    format!(" AND NOT ({})", substrate_match_sql(column))
}

/// v1.0.0 #3507 — bound-parameter dialect for a visibility SQL fragment that
/// BOTH backends splice into their own queries.
///
/// The visibility predicate itself (`crate::storage::visibility_clause`) is
/// engine-agnostic: it reads only the `scope_idx` / `agent_id_idx` /
/// `target_agent_id_idx` generated columns and `namespace`, all of which are
/// declared with the SAME projection expressions in the sqlite migration
/// ladder (v10 / v14 / v67) and in `src/store/postgres_schema.sql`. The one
/// thing that is NOT portable is how a bound parameter is spelled, so that —
/// and only that — is what this enum selects. Keeping ONE generator with a
/// dialect knob is the #951 rule applied to SQL: a second, hand-written pg
/// copy of the predicate is exactly the drift this project treats as a defect.
///
/// `Postgres` renders an explicit `::text` cast because a bare `$n` in an
/// `IS NULL` / `replace(...)` position gives the planner no type to infer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlParamStyle {
    /// `?n` — SQLite / `rusqlite` positional parameters.
    Sqlite,
    /// `$n::text` — PostgreSQL / `sqlx` numbered parameters.
    Postgres,
}

impl SqlParamStyle {
    /// Render bound TEXT parameter number `n` in this dialect.
    #[must_use]
    pub fn text_param(self, n: usize) -> String {
        match self {
            Self::Sqlite => format!("?{n}"),
            Self::Postgres => format!("${n}::text"),
        }
    }
}

/// v1.0.0 #3348 — is `ns` a substrate-owned namespace?
#[must_use]
pub fn is_substrate_namespace(ns: &str) -> bool {
    SUBSTRATE_NAMESPACES_EXACT.contains(&ns)
        || SUBSTRATE_NAMESPACE_PREFIXES
            .iter()
            .any(|p| ns.starts_with(p))
}

/// v1.0.0 #3348 — did the request EXPLICITLY name a substrate namespace?
///
/// An explicit namespace is the opt-in: `ai-memory inbox` and
/// `recall --namespace _messages/ai:me` both name the namespace they want, so
/// they keep working. An UNSCOPED read (`namespace = None`) never reaches
/// substrate rows.
#[must_use]
pub fn substrate_namespace_requested(requested: Option<&str>) -> bool {
    requested.is_some_and(is_substrate_namespace)
}

/// v1.0.0 #3345 — the LISTING form of [`substrate_namespace_requested`].
///
/// A namespace listing (`GET /api/v1/namespaces?prefix=…`) is filtered by a
/// HIERARCHICAL prefix rather than an exact namespace, so the opt-in has to
/// recognise a prefix that leads INTO substrate space as well as one that
/// names it: `?prefix=_curator` must reach `_curator/reports` exactly as
/// `?prefix=_curator/reports` does, or the opt-in would be a trap that
/// silently returns an empty page for a perfectly reasonable request.
///
/// An EMPTY prefix is not an opt-in — every namespace has it as an ancestor,
/// so honouring it would re-open the ambient listing this closes.
#[must_use]
pub fn substrate_listing_requested(prefix: Option<&str>) -> bool {
    prefix.is_some_and(|p| {
        !p.is_empty()
            && (is_substrate_namespace(p)
                || SUBSTRATE_NAMESPACE_PREFIXES
                    .iter()
                    .any(|sp| sp.starts_with(p))
                || SUBSTRATE_NAMESPACES_EXACT
                    .iter()
                    .any(|ns| ns.starts_with(p)))
    })
}

/// #9605 R2 — strict per-row substrate opt-in for `list_by_namespace_prefix`.
///
/// Unlike [`substrate_listing_requested`] (which matches any short string
/// that is a leading substring of a substrate name, such as `"_"` or `"_a"`),
/// a prefix scan over memories may surface a substrate row ONLY when
/// `row_namespace` is a substrate namespace matching `prefix`, AND `prefix`
/// explicitly names a substrate namespace (`is_substrate_namespace(prefix)`,
/// e.g. `"_agents"`, `"_subscriptions/"`, `"_messages/ai:alice"`,
/// `"_standard:"`) OR is a hierarchical namespace ancestor of `row_namespace`
/// (`namespace_subtree_contains(prefix, row_namespace)`, e.g. `"_curator"`
/// for `"_curator/reports"`). Single-character `"_"`, partial tokens like
/// `"_a"` or `"_standard"`, and mismatched substrate prefixes return `false`,
/// failing closed under `#3348`.
#[must_use]
pub fn substrate_prefix_admits_row(prefix: &str, row_namespace: &str) -> bool {
    !prefix.is_empty()
        && is_substrate_namespace(row_namespace)
        && row_namespace.starts_with(prefix)
        && (is_substrate_namespace(prefix) || namespace_subtree_contains(prefix, row_namespace))
}

/// v1.0.0 #3348 — the canonical read-surface predicate. Every ambient read
/// funnel (`recall`, `search`, `list`, `boot`/`session_start`, on BOTH backends)
/// routes through this instead of applying `is_visible_to_caller` only when a
/// caller happens to be resolvable.
///
/// ## The defect this closes
///
/// `caller: Option<&str>` carried a "`None` = single-tenant, trust ALL rows"
/// contract, and every read funnel implemented it as
/// `match caller { Some(c) => filter, None => passthrough }`. On a SHARED store
/// (the dogfood setup: three agents, one sqlite file) that made an unscoped
/// `recall` return every other agent's `_messages/<them>` inbox mail and the
/// `_agents` registry, ranked above the operator's own memories — a cross-agent
/// disclosure of A2A traffic dressed up as ordinary memories.
///
/// ## The posture
///
/// - A substrate row NEVER surfaces on an UNSCOPED read, whatever its scope.
///   This is what closes the `_agents` half: those rows can legitimately carry a
///   broad scope, so the scope predicate alone would still return them.
/// - Once the request names the substrate namespace explicitly, the row is
///   subject to the ordinary `is_visible_to_caller` gate, so a caller still
///   only sees their own mail.
/// - Past the ambient gate the historical contract is BYTE-IDENTICAL: `None`
///   still trusts all, `Some(c)` still applies the canonical predicate. Only
///   the AMBIENT reach of substrate namespaces changes, so single-tenant
///   deployments and every ordinary namespace behave exactly as before.
///
/// The opt-in the issue asks for is satisfied by NAMING the namespace, which
/// needs no new knob (and therefore no MCP-schema / param-census / docs SSOT
/// churn). An operator-wide `--include-system` override would lift exactly the
/// first check below and nothing else — the per-row `is_visible_to_caller`
/// gate is never lifted, by anyone.
#[must_use]
pub fn is_readable_on_query(
    mem: &Memory,
    caller: Option<&str>,
    requested_namespace: Option<&str>,
) -> bool {
    if is_substrate_namespace(&mem.namespace) && !substrate_namespace_requested(requested_namespace)
    {
        return false;
    }
    // Past the ambient gate the historical contract is unchanged: `Some(c)`
    // applies the canonical predicate, `None` is the documented single-tenant
    // trust-all posture.
    //
    // An earlier draft ALSO denied substrate rows to a `None` caller here.
    // That broke `ai-memory inbox` for every single-tenant operator: with no
    // `AI_MEMORY_AGENT_ID` set there is no caller to match `target_agent_id`
    // against, so naming your OWN inbox returned nothing. Caught by
    // `cli::boot::tests::boot_fetch_honours_an_explicit_inbox_namespace_3348`.
    //
    // RESIDUAL, stated rather than hidden: on a SHARED store with no configured
    // identity, explicitly naming `_messages/<someone-else>` still returns their
    // mail. That is the pre-existing `caller == None` trust-all contract
    // (#951/#1720), not something #3348 introduces, and narrowing it would
    // change every read surface for single-tenant deployments. #3348 closes the
    // AMBIENT disclosure — the one that needed no knowledge of the victim and
    // fired on a bare `recall`.
    match caller {
        Some(c) => is_visible_to_caller(mem, c),
        None => true,
    }
}

#[cfg(test)]
mod substrate_visibility_3348_tests {
    //! v1.0.0 #3348 — the substrate-namespace read posture.
    //!
    //! Reported on a shared sqlite store used by three agents: an unscoped
    //! `ai-memory recall` returned rows from `_messages/ai:fable`,
    //! `_messages/grok-build` and `_messages/ai:grok@pop-os` — other agents'
    //! A2A inbox mail — ranked ABOVE the operator's own memory, and
    //! `--as-agent <other>` additionally returned `_agents` registry rows.
    //!
    //! Every assertion here FAILS against the pre-#3348 predicate, which had
    //! no substrate notion at all and treated `caller == None` as trust-all.
    use super::*;
    use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};
    use serde_json::json;

    fn row(namespace: &str, metadata: serde_json::Value) -> Memory {
        Memory {
            id: "m-3348".to_string(),
            tier: Tier::Long,
            namespace: namespace.to_string(),
            title: "t".to_string(),
            content: "c".to_string(),
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            created_at: "2026-09-03T00:00:00Z".to_string(),
            updated_at: "2026-09-03T00:00:00Z".to_string(),
            metadata,
            memory_kind: MemoryKind::Observation,
            confidence_source: ConfidenceSource::CallerProvided,
            version: 1,
            ..Memory::default()
        }
    }

    /// A message delivered to `ai:other`: private by default, owned by the
    /// sender, addressed to the recipient via `target_agent_id`.
    fn inbox_row(recipient: &str) -> Memory {
        row(
            &format!("_messages/{recipient}"),
            json!({"agent_id": "ai:sender", "target_agent_id": recipient}),
        )
    }

    #[test]
    fn substrate_namespaces_are_recognised_3348() {
        for ns in [
            "_messages/ai:fable",
            "_messages/grok-build",
            "_inbox/ai:me",
            "_curator/reports",
            "_curator/rollback",
            "_subscriptions/ai:me",
            "_standard:proj/ns",
            "_agents",
            "_agent_sessions",
            "_standards",
        ] {
            assert!(
                is_substrate_namespace(ns),
                "#3348: `{ns}` is substrate bookkeeping, not a caller's knowledge"
            );
        }
        for ns in [
            "ai-memory-mcp",
            "fable-grok",
            "proj/team",
            // `_shared/<from>-><to>` is the `ai-memory share` DELIVERY
            // destination — a user-facing feature whose whole point is that the
            // recipient recalls the row ambiently. Deliberately NOT substrate.
            "_shared/ai:a->ai:b",
        ] {
            assert!(
                !is_substrate_namespace(ns),
                "#3348: `{ns}` must keep the ordinary read posture"
            );
        }
    }

    /// THE REPORTED DEFECT — an unscoped read with no resolvable identity used
    /// to return every row. Other agents' inbox mail must not surface.
    #[test]
    fn unscoped_read_withholds_other_agents_inbox_mail_3348() {
        let mail = inbox_row("ai:other");
        assert!(
            !is_readable_on_query(&mail, None, None),
            "#3348: an UNSCOPED recall/search/boot must not return `_messages/*` \
             mail addressed to somebody else — pre-fix `caller == None` meant \
             trust-all and this row ranked above the operator's own memories"
        );
        assert!(
            !is_readable_on_query(&mail, Some("ai:me"), None),
            "#3348: naming an identity does not make another agent's mail an \
             ambient result either"
        );
        // The ambient gate is what #3348 closes. Past it the historical
        // `caller == None` trust-all contract is deliberately unchanged — see
        // the RESIDUAL note on `is_readable_on_query`.
        assert!(
            is_readable_on_query(&mail, None, Some("_messages/ai:other")),
            "#3348 deliberately does NOT narrow the pre-existing single-tenant \
             trust-all posture for an explicitly named namespace; narrowing it \
             would break `ai-memory inbox` wherever AI_MEMORY_AGENT_ID is unset"
        );
    }

    /// The `_agents` half: a registry row can legitimately carry a BROAD scope,
    /// so the scope predicate alone would still return it. The substrate rule
    /// is what closes this.
    #[test]
    fn unscoped_read_withholds_registry_rows_even_when_collective_3348() {
        let registry = row(
            "_agents",
            json!({"agent_id": "ai:sender", "scope": "collective"}),
        );
        assert!(
            is_visible_to_caller(&registry, "ai:anyone"),
            "precondition: the scope predicate alone WOULD return this row"
        );
        assert!(
            !is_readable_on_query(&registry, Some("ai:anyone"), None),
            "#3348: `--as-agent <other>` returned `_agents` registry rows as \
             ordinary memories; a broad scope must not make substrate \
             bookkeeping ambient"
        );
    }

    /// Naming the namespace is the opt-in — this is how `ai-memory inbox` and
    /// `recall --namespace _messages/ai:me` keep working.
    #[test]
    fn explicit_substrate_namespace_returns_your_own_mail_3348() {
        let mine = inbox_row("ai:me");
        assert!(
            is_readable_on_query(&mine, Some("ai:me"), Some("_messages/ai:me")),
            "#3348: the recipient reading their OWN inbox by name must still work"
        );
    }

    /// The opt-in lifts the AMBIENT exclusion only. The per-row owner/inbox
    /// gate is never lifted, so naming someone else's inbox returns nothing.
    #[test]
    fn explicit_substrate_namespace_still_confines_to_the_addressee_3348() {
        let theirs = inbox_row("ai:other");
        assert!(
            !is_readable_on_query(&theirs, Some("ai:me"), Some("_messages/ai:other")),
            "#3348: naming another agent's inbox namespace must NOT hand over \
             their mail — the canonical owner/inbox predicate still applies"
        );
    }

    /// Ordinary namespaces keep the historical contract BYTE-FOR-BYTE, so a
    /// single-tenant deployment sees no behaviour change from #3348.
    #[test]
    fn ordinary_namespaces_keep_the_historical_posture_3348() {
        let private_row = row("ai-memory-mcp", json!({"agent_id": "ai:someone"}));
        assert!(
            is_readable_on_query(&private_row, None, None),
            "#3348 must not change the single-tenant `caller == None` trust-all \
             posture for ordinary namespaces"
        );
        assert!(
            !is_readable_on_query(&private_row, Some("ai:other"), None),
            "#3348 must not weaken the #1720 owner-keyed private gate either"
        );
        assert!(
            is_readable_on_query(&private_row, Some("ai:someone"), None),
            "the owner still reads their own row"
        );
    }
}

/// Apply caller and substrate admission before an optional scope-position filter.
///
/// #3499: `as_agent` only narrows a read. It never becomes the ownership,
/// governance, or ledger identity. With no caller, an explicit scope position
/// withholds private/inbox rows; omitting it preserves single-operator reads.
#[must_use]
pub fn is_readable_on_query_with_scope(
    mem: &Memory,
    caller: Option<&str>,
    requested_namespace: Option<&str>,
    as_agent: Option<&str>,
) -> bool {
    is_readable_on_query(mem, caller, requested_namespace)
        && as_agent.is_none_or(|scope| is_visible_to_scope_agent(mem, scope, caller))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};
    use serde_json::json;

    fn mem_with_metadata(metadata: serde_json::Value) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: "test-id".to_string(),
            tier: Tier::Long,
            namespace: "test-ns".to_string(),
            title: "test".to_string(),
            content: "test".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: "2026-05-20T00:00:00Z".to_string(),
            updated_at: "2026-05-20T00:00:00Z".to_string(),
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: vec![],
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    #[test]
    fn private_default_owner_can_see() {
        let m = mem_with_metadata(json!({"agent_id": "alice"}));
        assert!(is_visible_to_caller(&m, "alice"));
    }

    #[test]
    fn private_default_non_owner_cannot_see() {
        let m = mem_with_metadata(json!({"agent_id": "alice"}));
        assert!(!is_visible_to_caller(&m, "bob"));
    }

    #[test]
    fn explicit_private_owner_can_see() {
        let m = mem_with_metadata(json!({"agent_id": "alice", "scope": "private"}));
        assert!(is_visible_to_caller(&m, "alice"));
    }

    #[test]
    fn explicit_private_non_owner_cannot_see() {
        let m = mem_with_metadata(json!({"agent_id": "alice", "scope": "private"}));
        assert!(!is_visible_to_caller(&m, "bob"));
    }

    #[test]
    fn shared_scope_anyone_can_see() {
        // #1921 — an UNKNOWN / legacy scope string ("shared") stays broadly
        // visible: this is the documented federation shareable-shape posture
        // (#948 / #978, `scope=shared` projects to any allowlisted peer).
        // #1921 deliberately does NOT tighten this arm — only team/unit/org
        // move to subtree enforcement.
        let m = mem_with_metadata(json!({"agent_id": "alice", "scope": "shared"}));
        assert!(is_visible_to_caller(&m, "bob"));
        assert!(is_visible_to_caller(&m, "carol"));
    }

    #[test]
    fn collective_scope_anyone_can_see() {
        // `collective` is the ONLY scope that is genuinely world-readable.
        let m = mem_with_metadata(json!({"agent_id": "alice", "scope": "collective"}));
        assert!(is_visible_to_caller(&m, "bob"));
        assert!(is_visible_to_caller(&m, "carol"));
    }

    // ---- #1921 ADVERSARIAL: team/unit/org are subtree-restricted -------
    //
    // Reproduces the CWE-863 exploit: a co-tenant caller in a DIFFERENT
    // namespace subtree lists/gets a victim's team/unit/org-scoped row.
    // Pre-fix `is_visible_to_caller` returned `true` unconditionally for
    // these scopes; post-fix the cross-subtree caller is DENIED while the
    // in-subtree caller is still allowed.

    #[test]
    fn team_scope_blocks_cross_subtree_caller_1921() {
        let m = mem_with_metadata(json!({"agent_id": "victimorg/unitB/teamC/x", "scope": "team"}));
        // The row lives in the victim's team namespace.
        let m = Memory {
            namespace: "victimorg/unitB/teamC/x".to_string(),
            ..m
        };
        // Attacker in an unrelated subtree: BLOCKED (was leaked pre-fix).
        assert!(
            !is_visible_to_caller(&m, "attackerorg/unitZ/teamZ/a"),
            "#1921: cross-subtree caller must NOT see a team-scoped row"
        );
        // A peer inside the SAME team subtree: allowed (legit team read).
        assert!(
            is_visible_to_caller(&m, "victimorg/unitB/teamC/y"),
            "#1921: same-team caller retains legitimate visibility"
        );
    }

    #[test]
    fn unit_and_org_scope_block_cross_subtree_caller_1921() {
        let base = mem_with_metadata(json!({"agent_id": "victimorg/unitB/teamC/x"}));
        let unit_row = Memory {
            namespace: "victimorg/unitB/teamC/x".to_string(),
            metadata: json!({"agent_id": "victimorg/unitB/teamC/x", "scope": "unit"}),
            ..base.clone()
        };
        let org_row = Memory {
            namespace: "victimorg/unitB/teamC/x".to_string(),
            metadata: json!({"agent_id": "victimorg/unitB/teamC/x", "scope": "org"}),
            ..base
        };
        // Different org entirely → BLOCKED for both unit and org scope.
        assert!(!is_visible_to_caller(&unit_row, "attackerorg/u/t/a"));
        assert!(!is_visible_to_caller(&org_row, "attackerorg/u/t/a"));
        // Same unit, different team → unit + org scope visible.
        assert!(is_visible_to_caller(&unit_row, "victimorg/unitB/teamD/z"));
        assert!(is_visible_to_caller(&org_row, "victimorg/unitX/teamY/z"));
        // Anonymous synthetic id (no `/`) → no ancestors → fail-closed.
        assert!(!is_visible_to_caller(&unit_row, "anonymous:req-abc123"));
        assert!(!is_visible_to_caller(&org_row, "anonymous:req-abc123"));
    }

    #[test]
    fn inbox_target_can_see_private_row() {
        // Inbox carve-out: sender stamps target_agent_id; recipient
        // reads their own inbox even though scope=private under
        // sender's ownership.
        let m = mem_with_metadata(json!({
            "agent_id": "alice",
            "scope": "private",
            "target_agent_id": "bob"
        }));
        assert!(is_visible_to_caller(&m, "bob"));
        // Non-target non-owner still blocked.
        assert!(!is_visible_to_caller(&m, "carol"));
    }

    #[test]
    fn empty_owner_blocks_named_caller() {
        // Legacy unowned (no agent_id) scope=private rows are NOT
        // visible to a named caller — the empty `owner` string
        // doesn't match "alice", so the predicate denies. (Higher-
        // level handler code interprets empty owner as
        // "unowned-legacy" and may treat that as claimable, but
        // the predicate itself is strict-equality.)
        let m = mem_with_metadata(json!({"scope": "private"}));
        assert!(!is_visible_to_caller(&m, "alice"));
    }

    #[test]
    fn empty_owner_not_visible_to_empty_caller_9356() {
        // #9356 — the "" == "" equality was reachable (session_start read
        // the raw empty header; federation_sync_since falls back to ""), so
        // a blank caller saw every owner-less private row. Fail closed.
        let m = mem_with_metadata(json!({"scope": "private"}));
        assert!(!is_visible_to_caller(&m, ""));
        assert!(!is_visible_to_caller(&m, " \t"));
    }

    #[test]
    fn caller_owns_for_mutation_1786() {
        use crate::identity::owner_stamp::{
            MutationSite, UnstampedMutationMode, funnel, metadata_admits_mutation_with_mode,
        };
        let site = MutationSite::sqlite(funnel::UPDATE);
        // #3124 rule (e) census — the pre-#3124 pin "Unstamped row → ANYONE
        // may mutate" is the `warn` (default) posture of the ONE predicate;
        // `refuse` is its twin. Pinned through the explicit-mode seam so no
        // lib test has to mutate the process environment.
        let unstamped = mem_with_metadata(json!({}));
        assert!(metadata_admits_mutation_with_mode(
            &unstamped.metadata,
            &unstamped.id,
            "ai:alice",
            false,
            site,
            UnstampedMutationMode::Warn
        ));
        assert!(!metadata_admits_mutation_with_mode(
            &unstamped.metadata,
            &unstamped.id,
            "ai:alice",
            false,
            site,
            UnstampedMutationMode::Refuse
        ));
        // #3124 R2 — a MALFORMED (non-string) owner is neither matched nor
        // admitted as unstamped, in either posture (pre-#3124 `as_str()`
        // treated it as unstamped → mutable by anyone).
        let malformed = mem_with_metadata(json!({"agent_id": 123}));
        for mode in [UnstampedMutationMode::Warn, UnstampedMutationMode::Refuse] {
            assert!(!metadata_admits_mutation_with_mode(
                &malformed.metadata,
                &malformed.id,
                "123",
                false,
                site,
                mode
            ));
        }
        // #3124 — an unstamped row is not an addressed inbox row: the inbox
        // carve-out does not rescue it under `refuse` (the #1628 shape).
        let unstamped_inbox = mem_with_metadata(json!({"target_agent_id": "ai:bob"}));
        assert!(!metadata_admits_mutation_with_mode(
            &unstamped_inbox.metadata,
            &unstamped_inbox.id,
            "ai:bob",
            true,
            site,
            UnstampedMutationMode::Refuse
        ));

        // Self-owned → ok; cross-owner → REFUSED (the gap #1786 closes).
        let alice = mem_with_metadata(json!({"agent_id": "ai:alice"}));
        assert!(caller_owns_for_mutation(&alice, "ai:alice", false, site));
        assert!(!caller_owns_for_mutation(&alice, "ai:bob", false, site));

        // Daemon principal bypasses (curator / internal mutations).
        assert!(caller_owns_for_mutation(
            &alice,
            crate::identity::sentinels::DAEMON_PRINCIPAL,
            false,
            site
        ));

        // Inbox carve-out applies ONLY when allow_inbox=true (delete-side).
        let inbox = mem_with_metadata(json!({
            "agent_id": "ai:alice",
            "target_agent_id": "ai:bob"
        }));
        assert!(
            !caller_owns_for_mutation(&inbox, "ai:bob", false, site),
            "no inbox carve-out without allow_inbox"
        );
        assert!(
            caller_owns_for_mutation(&inbox, "ai:bob", true, site),
            "inbox recipient may mutate with allow_inbox"
        );
    }

    #[test]
    fn legacy_owner_admits_read_is_unchanged_3124() {
        // The read-side predicate keeps the pre-#3124 semantics verbatim.
        assert!(legacy_owner_admits_read(
            &mem_with_metadata(json!({})),
            "ai:x",
            true
        ));
        assert!(legacy_owner_admits_read(
            &mem_with_metadata(json!({"agent_id": 7})),
            "ai:x",
            false
        ));
        assert!(!legacy_owner_admits_read(
            &mem_with_metadata(json!({"agent_id": "ai:a"})),
            "ai:x",
            false
        ));
    }

    // -----------------------------------------------------------------------
    // #3386 — `is_visible_to_scope_agent`: the in-process twin of the SQL
    // `visibility_clause` (subtree arms keyed on `as_agent`, private arm keyed
    // on the identified caller).
    // -----------------------------------------------------------------------

    /// A `scope=team` row sitting in `acme/eng/notes`.
    fn team_scoped_row() -> Memory {
        let mut m = mem_with_metadata(json!({"agent_id": "acme/eng/alice", "scope": "team"}));
        m.namespace = "acme/eng/notes".to_string();
        m
    }

    #[test]
    fn scope_agent_subtree_arm_is_keyed_on_as_agent_3386() {
        let m = team_scoped_row();
        // ALLOWED — the scope agent is inside the row's team subtree.
        assert!(is_visible_to_scope_agent(
            &m,
            "acme/eng/alice",
            Some("acme/eng/alice")
        ));
        // DENIED — outside it, even though the CALLER can see the row. This is
        // the narrowing `as_agent` is supposed to perform and did not, pre-#3386.
        assert!(is_visible_to_caller(&m, "acme/eng/alice"));
        assert!(!is_visible_to_scope_agent(
            &m,
            "other/team/bob",
            Some("acme/eng/alice")
        ));
    }

    #[test]
    fn scope_agent_private_arm_is_keyed_on_the_caller_3386() {
        // Owner-keyed private (scope key ABSENT — the NHI default).
        let m = mem_with_metadata(json!({"agent_id": "ai:alice"}));
        // ALLOWED — the identified caller owns it; the scope agent is
        // irrelevant to the private arm, exactly as the SQL clause binds it.
        assert!(is_visible_to_scope_agent(&m, "ai:bob", Some("ai:alice")));
        // DENIED — no identified caller: FAIL CLOSED. A self-asserted
        // `as_agent` naming the owner must NOT unlock the row, or the wire
        // value would widen a fail-closed baseline.
        assert!(!is_visible_to_scope_agent(&m, "ai:alice", None));
        assert!(!is_visible_to_scope_agent(&m, "ai:bob", None));
        // DENIED — an identified caller who is not the owner.
        assert!(!is_visible_to_scope_agent(&m, "ai:alice", Some("ai:bob")));
    }

    #[test]
    fn scope_agent_preserves_legacy_inbox_recipient_3386() {
        let mut m = mem_with_metadata(json!({
            "agent_id": "ai:alice",
            "recipient_agent_id": "ai:bob",
        }));
        m.namespace = format!("{}ai:bob", crate::LEGACY_INBOX_NAMESPACE_PREFIX);
        assert!(is_visible_to_scope_agent(&m, "ai:bob", Some("ai:bob")));
        assert!(!is_visible_to_scope_agent(&m, "ai:bob", Some("ai:eve")));
        assert!(!is_visible_to_scope_agent(&m, "ai:bob", None));
        // The existing private-inbox fallback is namespace-bound.
        m.namespace = "team/notes".to_string();
        assert!(!is_visible_to_scope_agent(&m, "ai:bob", Some("ai:bob")));
    }

    #[test]
    fn scope_agent_broad_arms_need_no_caller_3386() {
        // `collective` and the closed legacy `shared` token stay broadly
        // visible with no caller at all — the private-arm tightening above
        // must not leak into them.
        let collective = mem_with_metadata(json!({"agent_id": "ai:alice", "scope": "collective"}));
        assert!(is_visible_to_scope_agent(&collective, "ai:bob", None));
        let shared = mem_with_metadata(json!({"agent_id": "ai:alice", "scope": "shared"}));
        assert!(is_visible_to_scope_agent(&shared, "ai:bob", None));
    }

    #[test]
    fn scope_agent_unrecognised_token_takes_the_private_arm_3386() {
        // #2633 — a typo'd token is owner-keyed private, so it also fails
        // closed without an identified caller. Pins that the extracted
        // `classify_scope` kept the #2633 narrowing on BOTH predicates.
        let m = mem_with_metadata(json!({"agent_id": "ai:alice", "scope": "sharedd"}));
        assert!(!is_visible_to_scope_agent(&m, "ai:alice", None));
        assert!(is_visible_to_scope_agent(&m, "ai:bob", Some("ai:alice")));
        // ... and that `is_visible_by_fields` is unchanged by the refactor.
        assert!(is_visible_to_caller(&m, "ai:alice"));
        assert!(!is_visible_to_caller(&m, "ai:bob"));
    }
}

#[cfg(test)]
mod legacy_inbox_3401_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_recipient_is_bound_to_namespace_and_cannot_override_target_3401() {
        let mut memory = Memory {
            namespace: "_messages/ai:recipient".into(),
            metadata: json!({"agent_id": "ai:sender", "recipient_agent_id": "ai:recipient"}),
            ..Default::default()
        };
        assert!(is_visible_to_caller(&memory, "ai:recipient"));
        assert!(!is_visible_to_caller(&memory, "ai:other"));
        assert!(!is_readable_on_query(&memory, Some("ai:recipient"), None));
        assert!(is_readable_on_query(
            &memory,
            Some("ai:recipient"),
            Some("_inbox/ai:recipient")
        ));
        memory.namespace = "ordinary".into();
        assert!(!is_visible_to_caller(&memory, "ai:recipient"));
        memory.namespace = "_messages/ai:recipient".into();
        memory.metadata[crate::META_KEY_TARGET_AGENT_ID] = json!("ai:other");
        assert!(!is_visible_to_caller(&memory, "ai:recipient"));
    }
}

#[cfg(test)]
mod substrate_sql_3345_tests {
    //! v1.0.0 #3345 — the SQL twin of [`super::is_substrate_namespace`] must
    //! accept EXACTLY the namespaces the Rust predicate accepts.
    //!
    //! The failure this pins is not hypothetical: the obvious spelling
    //! (`namespace LIKE '_curator/%'`) silently over-matches, because `_` is a
    //! single-character LIKE wildcard in both SQLite and PostgreSQL — it would
    //! also match `Xcurator/…`, withholding an ordinary caller's namespace from
    //! the embedder and quietly degrading their recall to keyword-only.

    use super::{
        SQL_AND_NOT_SUBSTRATE, SQL_IS_SUBSTRATE, is_substrate_namespace,
        substrate_listing_requested,
    };

    /// A corpus that spans every substrate shape plus the near-misses that a
    /// wildcard or a bare `starts_with` would wrongly capture.
    const CORPUS: &[&str] = &[
        "_curator/reports",
        "_curator/reports/daily",
        "_curator/rollback",
        "_messages/ai:carol",
        "_inbox/ai:carol",
        "_subscriptions/ai:carol",
        "_standard:proj",
        "_agents",
        "_agent_sessions",
        "_standards",
        // Near-misses — every one of these is an ORDINARY namespace.
        "Xcurator/reports",
        "acurator/reports",
        "_curator",
        "_agentsx",
        "_shared/alice->bob",
        "proj/notes",
        "team/_messages",
        "global",
    ];

    #[test]
    fn the_sql_predicate_matches_the_rust_predicate_row_for_row() {
        let conn = rusqlite::Connection::open_in_memory().expect("in-memory db");
        conn.execute("CREATE TABLE memories (namespace TEXT NOT NULL)", [])
            .expect("create");
        for ns in CORPUS {
            conn.execute("INSERT INTO memories (namespace) VALUES (?1)", [ns])
                .expect("insert");
        }

        let mut stmt = conn
            .prepare(&format!(
                "SELECT namespace FROM memories WHERE {} ORDER BY namespace",
                *SQL_IS_SUBSTRATE
            ))
            .expect("prepare match");
        let sql_matched: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .expect("query")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect");

        let mut rust_matched: Vec<String> = CORPUS
            .iter()
            .filter(|ns| is_substrate_namespace(ns))
            .map(|ns| (*ns).to_string())
            .collect();
        rust_matched.sort();

        assert_eq!(
            sql_matched, rust_matched,
            "#3345: the SQL and Rust forms of the substrate posture must not drift"
        );
        assert!(
            !sql_matched.iter().any(|ns| ns == "Xcurator/reports"),
            "#3345: `_` must not behave as a LIKE wildcard — an ordinary namespace \
             one character away from a substrate one must stay embeddable"
        );
    }

    #[test]
    fn the_exclusion_fragment_is_the_exact_complement() {
        let conn = rusqlite::Connection::open_in_memory().expect("in-memory db");
        conn.execute("CREATE TABLE memories (namespace TEXT NOT NULL)", [])
            .expect("create");
        for ns in CORPUS {
            conn.execute("INSERT INTO memories (namespace) VALUES (?1)", [ns])
                .expect("insert");
        }
        // The fragment is written to be ANDed onto an existing WHERE clause.
        let kept: i64 = conn
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM memories WHERE 1 = 1{}",
                    *SQL_AND_NOT_SUBSTRATE
                ),
                [],
                |r| r.get(0),
            )
            .expect("count");
        let expected = i64::try_from(
            CORPUS
                .iter()
                .filter(|ns| !is_substrate_namespace(ns))
                .count(),
        )
        .expect("fits i64");
        assert_eq!(
            kept, expected,
            "#3345: the exclusion fragment must keep exactly the non-substrate rows"
        );
    }

    #[test]
    fn a_listing_prefix_opts_in_by_naming_or_leading_into_substrate_space() {
        assert!(substrate_listing_requested(Some("_curator/reports")));
        assert!(
            substrate_listing_requested(Some("_curator")),
            "an ANCESTOR prefix must opt in, or `?prefix=_curator` is a trap \
             that returns an empty page"
        );
        assert!(substrate_listing_requested(Some("_agents")));
        assert!(!substrate_listing_requested(Some("proj")));
        assert!(
            !substrate_listing_requested(Some("")),
            "an empty prefix is an ancestor of everything — honouring it would \
             re-open the ambient listing this closes"
        );
        assert!(!substrate_listing_requested(None));
    }
}

#[cfg(test)]
mod namespace_read_scope_3505_tests {
    //! v1.0.0 #3505 — the NAMESPACE-level read scope the wake hub's topic
    //! derivation is built on.
    //!
    //! These pin the two properties a wrong implementation would silently
    //! break: the `/` boundary (a prefix must not swallow a longer sibling
    //! name) and the substrate exclusion (#3348 rows are never namespace-level
    //! readable, so a wake topic can never be another agent's mail).

    use super::*;

    /// The `/` in the descendant arm is the whole boundary. Without it,
    /// `eng` would admit `engineering` — a different tenant.
    #[test]
    fn a_prefix_never_swallows_a_longer_sibling_name_3505() {
        assert!(namespace_subtree_contains("eng", "eng"));
        assert!(namespace_subtree_contains("eng", "eng/alpha"));
        assert!(!namespace_subtree_contains("eng", "engineering"));
        assert!(!namespace_subtree_contains("eng", "engineering/alpha"));
        assert!(!namespace_subtree_contains("eng/alpha", "eng"));

        // And through the caller-facing predicate: `eng/alice` holds exactly
        // one ancestor prefix, `eng`.
        assert!(namespace_read_scope_admits("eng/alice", "eng/shared"));
        assert!(!namespace_read_scope_admits("eng/alice", "engineering"));
    }

    /// EXACTLY `compute_visibility_prefixes` indices 1..=3 — the caller's own
    /// namespace is absent because `private` is owner-keyed, not
    /// namespace-keyed, and anything above the org prefix is out of scope.
    #[test]
    fn the_prefixes_are_the_1921_team_unit_org_ancestors_3505() {
        assert_eq!(
            namespace_read_scope_prefixes("a/b/c/d/e"),
            vec![
                "a/b/c/d".to_string(),
                "a/b/c".to_string(),
                "a/b".to_string()
            ],
            "team, unit, org — and never the caller's own namespace"
        );
        assert!(
            namespace_read_scope_prefixes("flat").is_empty(),
            "a flat id has no ancestor, so it proves no namespace read scope"
        );
        assert!(
            namespace_read_scope_prefixes("").is_empty(),
            "an empty caller proves nothing"
        );
        assert!(
            !namespace_read_scope_admits("a/b/c/d/e", "a"),
            "`a` is ABOVE the org prefix `a/b`"
        );
    }

    /// #3348 — substrate namespaces are reachable only by naming them, so a
    /// namespace-level read scope over them does not exist. This is what stops
    /// a derived topic set from ever carrying another agent's inbox.
    #[test]
    fn substrate_namespaces_are_never_namespace_readable_3505() {
        // Well inside the caller's own subtree, and still refused.
        assert!(!namespace_read_scope_admits(
            "_inbox/team/alice",
            "_inbox/team/bob"
        ));
        for substrate in ["_agents", "_agent_sessions", "_standards"] {
            assert!(
                !namespace_read_scope_admits("_agents/team/alice", substrate),
                "{substrate} is substrate bookkeeping, never a read scope"
            );
        }
        assert!(
            !namespace_read_scope_admits("team/alice", ""),
            "an empty namespace is never admitted"
        );
    }
}

#[cfg(test)]
mod sql_param_style_3507_tests {
    //! v1.0.0 #3507 — the ONE visibility-clause generator serves both
    //! backends, and only the parameter dialect differs.
    //!
    //! Two properties are load-bearing and neither is obvious from reading
    //! the generator:
    //!
    //! 1. the SQLite rendering is BYTE-IDENTICAL to the pre-#3507 literal, so
    //!    adding the dialect knob cannot have silently changed what `recall`,
    //!    `search`, `list` and the source-uri paths admit;
    //! 2. the PostgreSQL rendering differs from it ONLY by substituting `?n`
    //!    with `$n::text` — if a future edit spelled the pg predicate
    //!    differently in any other way, the two backends would start
    //!    disagreeing about visibility, which is the #951 drift this crate
    //!    treats as a defect.

    use super::SqlParamStyle;

    /// The verbatim pre-#3507 SQLite rendering for `(start = 4, caller = 8,
    /// alias = "m")` — the shape `crate::storage::list_by_source_uri` binds.
    /// Frozen as a literal on purpose: deriving it from the generator would
    /// make the assertion a tautology.
    const FROZEN_SQLITE_4_8_M: &str = "AND (\
            ?4 IS NULL \
            OR m.scope_idx = 'collective' \
            OR (m.scope_idx = 'private' AND ?8 IS NOT NULL AND (m.agent_id_idx = ?8 OR m.target_agent_id_idx = ?8)) \
            OR (m.scope_idx = 'team' AND ?5 IS NOT NULL AND (m.namespace = ?5 OR m.namespace LIKE replace(replace(?5, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
            OR (m.scope_idx = 'unit' AND ?6 IS NOT NULL AND (m.namespace = ?6 OR m.namespace LIKE replace(replace(?6, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
            OR (m.scope_idx = 'org'  AND ?7  IS NOT NULL AND (m.namespace = ?7  OR m.namespace LIKE replace(replace(?7, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\'))\
        )";

    #[test]
    fn sqlite_rendering_is_byte_identical_to_the_pre_3507_literal() {
        assert_eq!(
            crate::storage::visibility_clause(SqlParamStyle::Sqlite, 4, 8, "m"),
            FROZEN_SQLITE_4_8_M,
            "#3507: the dialect knob must not have changed the SQLite predicate — \
             every existing recall/search/list call site renders through it"
        );
    }

    #[test]
    fn postgres_rendering_differs_only_in_parameter_dialect() {
        let sqlite = crate::storage::visibility_clause(SqlParamStyle::Sqlite, 4, 8, "m");
        let postgres = crate::storage::visibility_clause(SqlParamStyle::Postgres, 4, 8, "m");
        assert_ne!(sqlite, postgres, "the two dialects must not be identical");
        // Rewrite the sqlite form into the pg dialect and demand equality.
        // Highest index first so `?4` cannot be rewritten before `?8`.
        let mut rewritten = sqlite;
        for n in (4..=8).rev() {
            rewritten = rewritten.replace(&format!("?{n}"), &format!("${n}::text"));
        }
        assert_eq!(
            rewritten, postgres,
            "#3507: the postgres predicate must differ from the sqlite one ONLY by \
             the bound-parameter spelling — any other divergence makes the two \
             backends disagree about who can read what"
        );
    }

    #[test]
    fn text_param_renders_each_dialect() {
        assert_eq!(SqlParamStyle::Sqlite.text_param(3), "?3");
        assert_eq!(SqlParamStyle::Postgres.text_param(3), "$3::text");
    }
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
