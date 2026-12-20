// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

/// v1.0.0 [#2402] — one row in the operator's quarantine listing.
///
/// Plaintext IDENTIFYING metadata ONLY — deliberately NOT `content`. A
/// quarantined row is untrusted input by construction (the #1948 route-IN is
/// an UNATTRIBUTED federation write), and its content may additionally be
/// sealed at rest, where the `content` column holds an empty sentinel rather
/// than the memory. Projecting it into this new operator lane would either
/// surface untrusted bytes where nothing asked for them or render the
/// sentinel as though it were the text. The operator adjudicates from the
/// identity, releases, and then reads the row through the ordinary
/// decrypting, governed lanes.
///
/// [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedMemory {
    /// Memory id — the argument to `ai-memory quarantine release`.
    pub id: String,
    /// Namespace the row was written into.
    pub namespace: String,
    /// Row title (never sealed at rest; only `content` is).
    pub title: String,
    /// `memories.source` role label (e.g. `federation`), i.e. WHICH lane
    /// admitted it — the first thing an operator needs to adjudicate.
    pub source: String,
    /// `memories.memory_kind` discriminator.
    pub memory_kind: String,
    /// RFC3339 creation timestamp.
    pub created_at: String,
    /// RFC3339 last-update timestamp (quarantining bumps it).
    pub updated_at: String,
    /// #3945 / #10646 G-14 — held lifecycle state (`"quarantined"` or `"contaminated"`).
    #[serde(default)]
    pub lifecycle_state: String,
}

/// v0.8.0 Pillar 2 (#1709) — typed-cognition lifecycle state stored on the
/// `memories.lifecycle_state` column (schema v64).
///
/// The already-shipped Goal/Plan/Step [`crate::models::memory::MemoryKind`]s (commit 466a7c96)
/// gain a first-class lifecycle here: an agent can mark a Goal
/// `open → active → done`, a Plan `active → blocked → active → done`, etc.
/// The legal transition graph is enforced by
/// [`LifecycleState::can_transition_to`] at the write boundary (the MCP
/// `memory_update` path), NOT a SQL CHECK — so a future state needs no
/// migration (mirrors [`crate::models::action::ActionState`]).
///
/// Transition graph:
/// `open → {active, abandoned}`,
/// `active → {blocked, done, abandoned}`,
/// `blocked → {active, abandoned}`,
/// terminal `done` / `abandoned` accept no outbound edge (and there are
/// no self-loops).
///
/// `Open` is the initial state for every memory (the SQL
/// `DEFAULT 'open'` on the column handles the backfill contract for rows
/// that pre-date the v64 migration; new inserts that omit the field also
/// land at `Open`). An unrecognised value from a future schema read by an
/// older binary falls back to `Open` via the `unwrap_or_default()` chain
/// in `row_to_memory` (forward-compat).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    /// Initial / default — created, not yet being worked.
    #[default]
    Open,
    /// Actively being worked toward completion.
    Active,
    /// Stalled on an external dependency / gate. Re-entrant to `Active`.
    Blocked,
    /// Completed successfully (terminal).
    Done,
    /// Withdrawn before completion (terminal).
    Abandoned,
    /// v0.9.0 G13-mem (#1859) — logical delete: the row is retained in
    /// `memories` (id + cid preserved) so lineage-DAG traversal can still
    /// reach it as a provenance ancestor, but it is excluded from ordinary
    /// recall/list. Set ONLY by the system consolidation-tombstone path via
    /// a raw UPDATE (it is not a caller-reachable [`Self::can_transition_to`]
    /// target); terminal, mirroring [`crate::revisions::RecordKind::Tombstone`].
    Tombstoned,
    /// v1.0.0 R19/A3 (#1948, decision `560c8007`) — system-only quarantine:
    /// the row is STORED (bytes converge, CRDT-safe) but structurally hidden
    /// from every ordinary read/egress lane by the fail-CLOSED
    /// [`lifecycle_visible_clause`] allow-list. Set ONLY by the system
    /// route-in path (provenance-less inbound federation-receive under
    /// `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`) via a raw UPDATE — it is
    /// ABSENT from [`Self::can_transition_to`] and REJECTED by
    /// [`crate::validate::validate_lifecycle_state`] as caller input (no
    /// self-exfiltration, no self-quarantine). Terminal; cleared only via
    /// the route-out dequarantine helpers.
    Quarantined,
    /// v1.0.0 #3324 (#3266 MVG) — system-only CONTAMINATION taint,
    /// AUTO-PROPAGATED downstream over the provenance DAG when a root memory
    /// is invalidated: every record transitively derived from the invalidated
    /// root (the `derived_from` / `reflects_on` / `derives_from` subset P) is
    /// stamped `Contaminated` by the transactional auto-stamp
    /// [`crate::storage::stamp_contaminated_descendants`]. The row is STORED
    /// (bytes converge, CRDT-safe — the durable memory TEXT is never touched)
    /// but structurally hidden from every ordinary read/egress lane by the
    /// fail-CLOSED [`lifecycle_visible_clause`] allow-list (it is ABSENT from
    /// [`RECALL_VISIBLE_LIFECYCLE_STATES`]).
    ///
    /// Set ONLY by the system auto-stamp path via a raw UPDATE — it is ABSENT
    /// from [`Self::can_transition_to`] and REJECTED by
    /// [`crate::validate::validate_lifecycle_state`] as caller input (a caller
    /// can neither self-contaminate nor clear a taint). Terminal for caller
    /// purposes. The auto-stamp is REVERSIBLE: it records the pre-taint
    /// `lifecycle_state` in `metadata.contamination.prior_lifecycle_state` so a
    /// future `swarm_rewind` can restore the exact prior state.
    Contaminated,
}

impl LifecycleState {
    /// Column-wire string (matches the SQL `DEFAULT 'open'` value).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Active => "active",
            Self::Blocked => "blocked",
            Self::Done => "done",
            Self::Abandoned => "abandoned",
            Self::Tombstoned => "tombstoned",
            Self::Quarantined => "quarantined",
            Self::Contaminated => "contaminated",
        }
    }

    /// Parse the column-wire string. Returns `None` on unrecognised values
    /// so callers can fall back to `Open` (forward-compat with future
    /// variants that land in a newer DB on an older binary).
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "open" => Some(Self::Open),
            "active" => Some(Self::Active),
            "blocked" => Some(Self::Blocked),
            "done" => Some(Self::Done),
            "abandoned" => Some(Self::Abandoned),
            "tombstoned" => Some(Self::Tombstoned),
            "quarantined" => Some(Self::Quarantined),
            "contaminated" => Some(Self::Contaminated),
            _ => None,
        }
    }

    /// Enumerate every variant in declaration order. Used by the
    /// transition-enforcement error message + the capabilities surface.
    #[must_use]
    pub fn all() -> &'static [Self] {
        &[
            Self::Open,
            Self::Active,
            Self::Blocked,
            Self::Done,
            Self::Abandoned,
            Self::Tombstoned,
            Self::Quarantined,
            Self::Contaminated,
        ]
    }

    /// Terminal states accept no outbound transition. `Tombstoned` (the
    /// v0.9.0 G13-mem logical-delete state), `Quarantined` (the v1.0.0
    /// R19/A3 system-only quarantine), and `Contaminated` (the v1.0.0 #3324
    /// auto-propagated invalidation taint) are terminal like `Done` /
    /// `Abandoned`.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Done
                | Self::Abandoned
                | Self::Tombstoned
                | Self::Quarantined
                | Self::Contaminated
        )
    }

    /// System-only states — never settable by a caller. They are ABSENT
    /// from [`Self::can_transition_to`] (so the `memory_update` transition
    /// path can never reach them) AND rejected by
    /// [`crate::validate::validate_lifecycle_state`] as caller input. Set
    /// only by the system tombstone / quarantine / contamination
    /// raw-UPDATE paths.
    #[must_use]
    pub fn is_system_only(self) -> bool {
        matches!(
            self,
            Self::Tombstoned | Self::Quarantined | Self::Contaminated
        )
    }

    /// Whether this state is surfaced on ordinary read/egress lanes
    /// (recall, list, search, export, forensic bundle, federation
    /// catch-up, kg traversal). The Rust mirror of the SQL
    /// [`lifecycle_visible_clause`] allow-list — fail-CLOSED: only the
    /// [`RECALL_VISIBLE_LIFECYCLE_STATES`] set is visible; `Tombstoned`,
    /// `Quarantined`, and any future/unknown state are hidden. Used by the
    /// HNSW/linear-scan recall branches that filter loaded [`crate::models::memory::Memory`] rows
    /// in Rust rather than in SQL.
    #[must_use]
    pub fn is_recall_visible(self) -> bool {
        RECALL_VISIBLE_LIFECYCLE_STATES.contains(&self)
    }

    /// v1.0.0 R19/A3 (#1948) route-OUT — the state a quarantined row returns
    /// to when it is dequarantined (either dequarantine-on-attest, when the
    /// author's write later verifies, or an operator dequarantine).
    ///
    /// Only a [`Self::Quarantined`] row dequarantines; every other state
    /// yields `None` (a no-op — nothing to clear). The target is
    /// [`Self::Open`] (the initial working state) so the row rejoins ordinary
    /// [`lifecycle_visible_clause`] visibility. Applied via a raw UPDATE
    /// (`Quarantined` is absent from [`Self::can_transition_to`], so this is
    /// deliberately NOT a caller transition).
    #[must_use]
    pub fn dequarantine_target(self) -> Option<Self> {
        matches!(self, Self::Quarantined).then_some(Self::Open)
    }

    /// Whether `self → to` is a legal lifecycle transition. No self-loops;
    /// terminals (`Done` / `Abandoned`) go nowhere.
    #[must_use]
    pub fn can_transition_to(self, to: Self) -> bool {
        matches!(
            (self, to),
            (Self::Open, Self::Active)
                | (Self::Open, Self::Abandoned)
                | (Self::Active, Self::Blocked)
                | (Self::Active, Self::Done)
                | (Self::Active, Self::Abandoned)
                | (Self::Blocked, Self::Active)
                | (Self::Blocked, Self::Abandoned)
        )
    }

    /// Boids `#10646` (`G-16`) — whether a federation merge may move a stored
    /// row from `self` to `to`.
    ///
    /// For non-overlay caller-visible states (`open`/`active`/`blocked`/`done`/`abandoned`),
    /// this enforces the transitive closure of [`Self::can_transition_to`]:
    /// multi-hop forward progress between sync batches (e.g. `open -> active -> done`
    /// arriving as `open -> done`) is permitted, while backward transitions
    /// (`active -> open`, `blocked -> open`) and terminal-state regressions
    /// (`done -> *`, `abandoned -> *`) are rejected.
    ///
    /// System states (`tombstoned`, route-IN `quarantined`) are outside the
    /// caller transition graph and keep their `#3750` / variant-B rules.
    #[must_use]
    pub fn can_federation_transition_to(self, to: Self) -> bool {
        if self == to || !self.is_recall_visible() || !to.is_recall_visible() {
            return true;
        }
        matches!(
            (self, to),
            (
                Self::Open,
                Self::Active | Self::Blocked | Self::Done | Self::Abandoned
            ) | (Self::Active, Self::Blocked | Self::Done | Self::Abandoned)
                | (Self::Blocked, Self::Active | Self::Done | Self::Abandoned)
        )
    }
}

impl std::fmt::Display for LifecycleState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// v1.0.0 R19/A3 (#1948, decision `560c8007`) — the fail-CLOSED allow-list
/// of lifecycle states that are surfaced on ordinary read/egress lanes.
///
/// This is the ONE canonical vocabulary for read-path visibility. It is an
/// **allow-list, not a deny-list**: any state NOT in this set — the
/// system-only [`LifecycleState::Tombstoned`] / [`LifecycleState::Quarantined`],
/// or any future/unknown value read by an older binary — is invisible.
/// Adding a caller-visible state is a one-line edit here; forgetting to add
/// a new system-only state fails safe (hidden by default).
///
/// The SQL twin is [`lifecycle_visible_clause`]; the Rust twin is
/// [`LifecycleState::is_recall_visible`]. Both derive their vocabulary from
/// this slice — the allow-list is never re-spelled as scattered literals.
pub const RECALL_VISIBLE_LIFECYCLE_STATES: [LifecycleState; 5] = [
    LifecycleState::Open,
    LifecycleState::Active,
    LifecycleState::Blocked,
    LifecycleState::Done,
    LifecycleState::Abandoned,
];

/// v1.0.0 R19/A3 (#1948, decision `560c8007`) — build the shared
/// fail-CLOSED lifecycle-visibility SQL fragment for a read/egress lane.
///
/// Returns `AND (<col> IS NULL OR <col> IN ('open', ...))` with a leading
/// `AND ` so it drops into a `WHERE` that already has preceding predicates
/// (mirrors the storage-layer `visibility_clause` /
/// `archived_source_clause` fragments). The allow-list is generated from
/// [`RECALL_VISIBLE_LIFECYCLE_STATES`] via `as_str()` — never hardcoded
/// literals — so the vocabulary lives in exactly one place.
///
/// `NULL` is treated as **visible-legacy**: the v64 column is
/// `lifecycle_state TEXT NOT NULL DEFAULT 'open'`, so live `memories` rows
/// are never NULL, but `COALESCE`/`LEFT JOIN` read shapes can surface a
/// NULL; those legacy/derived reads keep their prior visibility.
///
/// The fragment is **placeholder-free** (literal allow-list) so injecting
/// it never renumbers a call site's bound parameters. It is used verbatim
/// by BOTH backends (SQLite `?N` and Postgres `$N` queries) because it
/// binds nothing.
///
/// `table_alias` is the memories-table alias in the host query (`"m"`,
/// `"memories"`, or `""` for an unqualified column).
#[must_use]
/// Qualify the `lifecycle_state` column with a trusted SQL alias (bare when
/// `table_alias` is empty) - the single spelling shared by the
/// visibility-clause builders and the #2894 restore re-open assignment, so
/// the alias qualification cannot drift between them (pm-v3.1
/// hardcoded-literals ratchet: one named site, not three copies).
fn qualified_lifecycle_col(table_alias: &str) -> String {
    if table_alias.is_empty() {
        crate::models::field_names::LIFECYCLE_STATE.to_string()
    } else {
        format!(
            "{table_alias}.{}",
            crate::models::field_names::LIFECYCLE_STATE
        )
    }
}

pub fn lifecycle_visible_clause(table_alias: &str) -> String {
    let col = qualified_lifecycle_col(table_alias);
    let mut list = String::new();
    for (i, state) in RECALL_VISIBLE_LIFECYCLE_STATES.iter().enumerate() {
        if i > 0 {
            list.push_str(", ");
        }
        list.push('\'');
        list.push_str(state.as_str());
        list.push('\'');
    }
    format!("AND ({col} IS NULL OR {col} IN ({list}))")
}

/// v1.0.0 #3690 / #3695 / #3699 — the `(title, namespace)` slot belongs to
/// LIVE rows only: the predicate of the PARTIAL unique index both adapters
/// carry from schema v100 (`idx_memories_title_ns` on sqlite,
/// `memories_title_ns_uidx` on postgres). A consolidation tombstone gives
/// its slot up, so a later store of the same title is a fresh, visible row
/// and never a write INTO the hidden one (#3690: the CLI printed an id and
/// `get`/`list`/`recall` never showed the text).
///
/// The text is spelled verbatim at every `ON CONFLICT (title, namespace)`
/// target — an upsert only matches a partial index whose predicate it
/// repeats — and in both v100 migration rungs; a structural test pins every
/// target to this ONE const so a future target cannot drift back to the
/// full form. Deliberately `<> 'tombstoned'` and NOT the recall allow-list
/// (the #3690 vote, Q4): a quarantined or contaminated row KEEPS its slot,
/// and the write funnels refuse to write into it with a typed conflict
/// instead ([`LifecycleState::title_slot_admission`]) — widening the index
/// would let a quarantine route-in insert beside a live row and diverge
/// replicas, and would make dequarantine-on-attest collide with a live key
/// holder. NULL-safe: the column is `NOT NULL DEFAULT 'open'`.
pub const TITLE_SLOT_INDEX_PREDICATE: &str = "lifecycle_state <> 'tombstoned'";

/// #3690 — what a write funnel may do when a row already holds the
/// `(title, namespace)` it is about to claim. Derived ONCE from the row's
/// [`LifecycleState`] and consulted by every CREATE funnel on both adapters
/// BEFORE its statement runs, so the admission and the disposition read the
/// same value (the #3730 rule: a gate that runs before the lookup that
/// qualifies it is not a gate). #3750 — the FEDERATION funnels do NOT consult
/// it, so on the replication path the #3730 gate is unenforced (a known gap,
/// code fix deferred to v1.1). The same-id merge path also DIVERGES by backend
/// for the system-only states (`quarantined` / `contaminated`), so there is no
/// single mechanism to name here: sqlite `db::merge_inbound` reaches them
/// through `db::get`, which HIDES a non-recall-visible row (#2402), so the write
/// takes `insert_if_newer` (SQL-CASE LWW + a 5-key metadata rebuild that
/// DESTROYS the contamination record); postgres `merge_inbound` reads the row
/// RAW (no lifecycle filter) and field-merges via `merge_memory`
/// (`crate::models::crdt_merge`), whose deep metadata merge PRESERVES it. For
/// RECALL-VISIBLE states both backends field-merge via crdt_merge. That
/// preserve-vs-destroy asymmetry is the #3905 cross-backend parity defect
/// (described here, not fixed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TitleSlotAdmission {
    /// The occupant is a live, caller-visible row: the funnel's ordinary
    /// arm applies (merge / refuse / same-id CAS).
    Occupied,
    /// The occupant is a consolidation tombstone: it holds NO slot (the v100
    /// partial index excludes it), so the write lands as a fresh row beside
    /// it. Nothing is written into the tombstone.
    Free,
    /// The occupant is hidden for a SECURITY reason (`quarantined` /
    /// `contaminated`) or an unknown future state: it keeps its slot, and
    /// the write is refused with a typed conflict that does NOT name the
    /// hidden row (#3695). Writing into it would launder the quarantine and
    /// hand a peer-attributed row the local author's text.
    Refused,
}

impl LifecycleState {
    /// #3690 — the ONE admission predicate for a `(title, namespace)`
    /// occupant, see [`TitleSlotAdmission`].
    #[must_use]
    pub fn title_slot_admission(self) -> TitleSlotAdmission {
        if self == Self::Tombstoned {
            TitleSlotAdmission::Free
        } else if self.is_recall_visible() {
            TitleSlotAdmission::Occupied
        } else {
            TitleSlotAdmission::Refused
        }
    }

    /// #3690 — [`Self::title_slot_admission`] over the RAW column text a
    /// write funnel just read. An unrecognised value (a state a newer binary
    /// wrote) is NOT a live occupant the funnel may merge into and NOT a
    /// tombstone that gave its slot up: it is [`TitleSlotAdmission::Refused`]
    /// (fail-closed), so an older binary refuses rather than writes into a
    /// row whose hiding reason it cannot read.
    #[must_use]
    pub fn title_slot_admission_for(raw: &str) -> TitleSlotAdmission {
        Self::from_str(raw).map_or(TitleSlotAdmission::Refused, Self::title_slot_admission)
    }
    /// v1.0.0 #2894 - the ONE re-open predicate for a rollback restore: a
    /// `restore_or_conflict` write that merges into a stored row re-opens it
    /// (returns it to a caller-visible lifecycle) exactly when the STORED row
    /// is a consolidation tombstone and the INCOMING snapshot is itself a
    /// visible state. Every other combination keeps the stored lifecycle: a
    /// stored visible row keeps its (possibly advanced) state (#1709 - the
    /// plain re-store rule, unchanged), and a stored quarantined /
    /// contaminated row is NEVER re-opened by a restore (those funnels refuse
    /// before the statement runs, #3695). The statement-level twin
    /// ([`crate::models::restore_reopen_lifecycle_assignment`], called by
    /// BOTH adapters) renders this same decision into the restore `DO UPDATE`
    /// arm so it holds atomically; this bool form is what unit tests pin
    /// directly.
    #[must_use]
    pub fn restore_reopens_row(stored: Self, incoming: Self) -> bool {
        stored == Self::Tombstoned && incoming.is_recall_visible()
    }
}

/// #3690 — the ONE upsert conflict target for the `(title, namespace)` slot,
/// on both adapters: an upsert matches a PARTIAL unique index only when its
/// conflict target repeats the index predicate, so every
/// `INSERT … ON CONFLICT` funnel that claims a title spells THIS (built from
/// [`TITLE_SLOT_INDEX_PREDICATE`], pinned equal by a unit test) and never
/// the bare `ON CONFLICT (title, namespace)` form, which would target an
/// index that no longer exists at v100 and fail every upsert. The structural
/// pin `tests/title_slot_conflict_targets_3690.rs` refuses a bare target
/// anywhere under `src/`.
pub const TITLE_SLOT_CONFLICT_TARGET: &str =
    "ON CONFLICT (title, namespace) WHERE lifecycle_state <> 'tombstoned'";

/// #3690 — the DO-UPDATE backstop every merge arm appends: the merge fires
/// only when the occupant is caller-VISIBLE, so a `quarantined` /
/// `contaminated` occupant makes the statement update nothing (zero
/// `RETURNING` rows → the funnel's typed, non-naming conflict) even when a
/// concurrent quarantine landed between the funnel's admission probe and
/// its statement. Same allow-list as [`lifecycle_visible_clause`]; the
/// tombstone case never reaches the arm because the index excludes it.
#[must_use]
pub fn title_slot_merge_backstop(table_alias: &str) -> String {
    format!(
        "{TITLE_SLOT_MERGE_BACKSTOP_HEAD} {}",
        lifecycle_visible_clause(table_alias)
    )
}

/// #3690 — the fixed head of [`title_slot_merge_backstop`]; a funnel that
/// must DROP the backstop (the same-id tombstone restore, which re-targets
/// the merge arm at the PRIMARY KEY) splits its literal here.
pub const TITLE_SLOT_MERGE_BACKSTOP_HEAD: &str = "WHERE 1 = 1";

/// v1.0.0 #2894 - the statement-level twin of
/// [`LifecycleState::restore_reopens_row`] for the restore `DO UPDATE` arm.
/// Called by BOTH adapters (sqlite `storage::INSERT_UPSERT_SQL`, postgres
/// `store_with_embedding_inner`) so the re-open decision lives at exactly
/// ONE site: `CASE WHEN <stored> IS the consolidation tombstone AND the
/// incoming snapshot IS a recall-visible state THEN the snapshot's lifecycle
/// ELSE the stored lifecycle END`. The incoming-state arm reuses
/// [`lifecycle_visible_clause`] (the same allow-list `is_recall_visible`
/// mirrors), so a quarantined / contaminated / unknown snapshot keeps the
/// row hidden even if it ever reached the statement, and a concurrent
/// quarantine that lands between the funnel's admission probe and its
/// statement still updates nothing - the guard is evaluated atomically in
/// the statement, exactly like [`title_slot_merge_backstop`].
///
/// `table_alias` must be a trusted SQL alias (both adapters pass the
/// `memories` table name their `DO UPDATE` arm already qualifies).
#[must_use]
pub fn restore_reopen_lifecycle_assignment(table_alias: &str) -> String {
    let stored_col = qualified_lifecycle_col(table_alias);
    let incoming_visible = lifecycle_visible_clause("excluded");
    let incoming_visible = incoming_visible
        .strip_prefix("AND ")
        .unwrap_or(incoming_visible.as_str());
    format!(
        "CASE WHEN {stored_col} = '{}' AND {incoming_visible} THEN excluded.{} ELSE {stored_col} END",
        LifecycleState::Tombstoned.as_str(),
        crate::models::field_names::LIFECYCLE_STATE,
    )
}

/// Exclude quarantined rows from invalidation review queues (#3614).
///
/// These queues must retain contaminated dependents for curator review (#3324),
/// so they cannot use [`lifecycle_visible_clause`]. Other lifecycle states,
/// including lineage tombstones, retain their existing listing behavior.
/// `table_alias` must be a trusted SQL alias, or empty for an unqualified column.
#[must_use]
pub fn quarantine_hidden_clause(table_alias: &str) -> String {
    let col = qualified_lifecycle_col(table_alias);
    let quarantined = LifecycleState::Quarantined.as_str();
    format!("AND ({col} IS NULL OR {col} <> '{quarantined}')")
}
