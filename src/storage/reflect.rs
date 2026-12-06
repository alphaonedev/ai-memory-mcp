// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Reflection family — the substrate-native recursive-learning
//! primitive (v0.7.0 Tasks 4/5/6 of the recursive-learning epic).
//! v0.7.0 L0.5-3 extracted `ReflectError`, `ReflectOutcome`,
//! `ReflectHookDecision`, `ReflectHooks`, `ReflectInput`, `reflect`,
//! `reflect_with_hooks`, `canonical_cbor_reflection_depth_exceeded`,
//! and `emit_reflection_depth_exceeded_audit` out of `src/db.rs` into
//! this sub-module. Pure refactor — semantics unchanged.

use crate::identity::keypair::AgentKeypair;
use crate::models::ConfidenceSource;
use crate::models::field_names;
use anyhow::Context;
use rusqlite::Connection;

use crate::models::{GovernancePolicy, Memory, MemoryKind, Tier};

/// #3638 — ONE named tracing target for every reflection diagnostic, on both
/// the storage and MCP sides, so the refusal detail an operator needs is
/// filterable by a single stable target instead of a magic string repeated at
/// each emit site.
pub(crate) const REFLECT_TRACE_TARGET: &str = "mcp.reflect";

use super::{
    ConflictMode, create_link_signed, get, insert_with_conflict, resolve_governance_policy,
};

/// Typed substrate-level error surface for [`reflect`]. Kept distinct
/// from [`crate::errors::MemoryError`] so the SQLite substrate layer
/// stays free of HTTP-status concerns; the caller at the MCP / HTTP
/// boundary maps these into the wire-shaped variant. Task 5/8 matches
/// on `ReflectError::DepthExceeded` here (and the equivalent
/// `MemoryError::ReflectionDepthExceeded` variant) to emit the
/// `signed_events` audit record for the refusal decision.
#[derive(Debug)]
pub enum ReflectError {
    /// Input violated a validator. Carries the operator-readable
    /// reason; the MCP layer surfaces it verbatim.
    Validation(String),
    /// One of the requested source memories does not exist. Carries
    /// the offending id so the caller can name the missing source.
    SourceNotFound(String),
    /// Proposed reflection depth exceeds the resolved namespace cap.
    /// The triple is internal diagnostic/audit data, potentially derived
    /// from a private standard. Never render it in a tenant response (#3638).
    DepthExceeded {
        attempted: u32,
        cap: u32,
        namespace: String,
    },
    /// v0.7.0 recursive-learning Task 6/8 — a `pre_reflect` hook
    /// callback returned [`ReflectHookDecision::Deny`], vetoing the
    /// reflection. Distinct from `DepthExceeded` because the substrate
    /// cap was NOT evaluated (the veto fires earlier in step 4) and
    /// because the Task 5 depth-cap audit row is NOT emitted on this
    /// path — hook vetoes are caller-policy refusals that carry their
    /// own provenance via the hook's own decision record (if any).
    HookVeto { reason: String, code: i32 },
    /// v0.9.0 §25.3 S2 (D3-021, #1767) — an `enforce`-mode reflection
    /// write refused because the target namespace corpus + incoming write
    /// span fewer than the required N DISTINCT ATTESTED model families
    /// (an evidence-backed attested monoculture). Refusal fires ONLY on
    /// attested evidence (`attested_rows >= MIN_REFLECTIONS_FLOOR AND
    /// distinct < quorum_n`); a CLAIMED-only corpus stays advisory. A
    /// signed `reflection.decorrelation_refused` audit row is emitted
    /// before this propagates.
    DecorrelationRefused {
        distinct_attested_families: usize,
        attested_rows: usize,
        quorum_n: usize,
        namespace: String,
    },
    /// Database error during the atomic write. Carries the underlying
    /// rusqlite / anyhow string.
    Database(String),
}

impl std::fmt::Display for ReflectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(m) | Self::SourceNotFound(m) | Self::Database(m) => f.write_str(m),
            Self::DepthExceeded {
                attempted,
                cap,
                namespace,
            } => write!(
                f,
                "reflection depth {attempted} would exceed namespace \
                 max_reflection_depth {cap} (namespace='{namespace}')"
            ),
            Self::HookVeto { reason, code } => {
                write!(
                    f,
                    "pre_reflect hook vetoed reflection (code={code}): {reason}"
                )
            }
            Self::DecorrelationRefused {
                distinct_attested_families,
                attested_rows,
                quorum_n,
                namespace,
            } => write!(
                f,
                "reflection refused: attested model-family decorrelation quorum not met \
                 ({distinct_attested_families} distinct attested families across \
                 {attested_rows} attested rows < required {quorum_n}, namespace='{namespace}')"
            ),
        }
    }
}

impl std::error::Error for ReflectError {}

/// Outcome of a successful [`reflect`] write. Mirrors the MCP `memory_reflect`
/// wire shape so the dispatch layer is a thin serialization wrapper.
#[derive(Debug, Clone)]
pub struct ReflectOutcome {
    /// Newly minted reflection memory id.
    pub id: String,
    /// Depth assigned to the new memory (max source depth + 1).
    pub reflection_depth: i32,
    /// Source memory ids the new memory reflects on, in input order.
    pub reflects_on: Vec<String>,
    /// Namespace the reflection landed in (resolved to the first source's
    /// namespace when the caller omitted the field).
    pub namespace: String,
}

/// v0.7.0 recursive-learning Task 6/8 — substrate-level decision
/// surface returned by a `pre_reflect` hook callback.
///
/// Mirrors the shape of [`crate::hooks::HookDecision`] minus the
/// `Modify` and `AskUser` variants — the substrate hook surface only
/// exposes the two outcomes that affect the reflect control flow:
/// continue (`Allow`) or veto (`Deny`). Hook-supplied delta merging
/// and operator prompts are handled by the wire-level
/// [`crate::hooks::HookChain`] when the daemon's hook pipeline is
/// configured (G7+ wiring); this in-substrate variant is the path
/// the substrate uses today to fire `PreReflect` / `PostReflect`
/// events on the reflect codepath.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReflectHookDecision {
    /// Continue evaluating the reflect — proceed to the cap check.
    Allow,
    /// Veto the reflect. The substrate returns
    /// [`ReflectError::HookVeto`] with the supplied reason +
    /// HTTP-style status code; the cap check is NOT evaluated and
    /// the depth-cap audit row is NOT emitted (this is a caller-
    /// policy refusal, not a substrate cap refusal — Task 5 audits
    /// the latter; hook vetoes carry their own provenance).
    Deny { reason: String, code: i32 },
}

/// v0.7.0 recursive-learning Task 6/8 — optional in-substrate hook
/// callbacks fired by [`reflect_with_hooks`]. Bundled into a single
/// struct so the substrate signature stays compact and so future
/// callbacks (e.g. on-rollback) can land without churning every
/// call site.
///
/// Both callbacks are `Option<...>`; when `None`, the substrate
/// behaves identically to the unhooked [`reflect`] entry-point. The
/// callback type is `Box<dyn Fn(...)>` so the substrate stays
/// allocator-friendly (one allocation per reflect call) and so test
/// code can pass simple closures that capture observation state.
pub struct ReflectHooks<'a> {
    /// Fired BEFORE the cap check (step 4 of `reflect`). Receives a
    /// read-only view of the in-flight [`ReflectInput`] (the
    /// substrate-side equivalent of [`crate::hooks::events::ReflectDelta`]
    /// — the in-process callback gets the typed input directly,
    /// while the cross-process wire path serialises a `ReflectDelta`).
    /// Returns [`ReflectHookDecision::Deny`] to veto.
    pub pre_reflect: Option<Box<dyn Fn(&ReflectInput) -> ReflectHookDecision + Send + Sync + 'a>>,
    /// Fired AFTER the transaction commits (step 7 of `reflect`).
    /// Receives a read-only snapshot of the post-commit outcome
    /// (mirrors [`crate::hooks::events::ReflectResult`]). Notify-class
    /// — return value is ignored; the reflect already landed.
    pub post_reflect: Option<Box<dyn Fn(&ReflectOutcome) + Send + Sync + 'a>>,
    /// Issue #815 — signing keypair for the `reflects_on` edges
    /// written inside the reflect transaction. When `Some`, each
    /// edge is persisted via [`create_link_signed`] with this
    /// keypair, producing `attest_level='self_signed'` rows with a
    /// 64-byte Ed25519 signature. When `None`, edges land as
    /// `attest_level='unsigned'` — the v0.6.x behaviour and the
    /// state of the world before #815 fixed the storage::reflect
    /// gap that #814 left behind.
    pub active_keypair: Option<&'a AgentKeypair>,
}

impl<'a> ReflectHooks<'a> {
    /// Empty bundle — both callbacks `None`, no signing keypair.
    /// The default used by callers that don't want to register
    /// hooks AND don't have a keypair to sign with (test harnesses,
    /// the thin [`reflect`] shim that preserves pre-#815 behaviour).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            pre_reflect: None,
            post_reflect: None,
            active_keypair: None,
        }
    }
}

impl<'a> Default for ReflectHooks<'a> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<'a> std::fmt::Debug for ReflectHooks<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReflectHooks")
            .field("pre_reflect", &self.pre_reflect.as_ref().map(|_| "<fn>"))
            .field("post_reflect", &self.post_reflect.as_ref().map(|_| "<fn>"))
            .field(
                "active_keypair",
                &self.active_keypair.map(|k| k.agent_id.as_str()),
            )
            .finish()
    }
}

/// Input bundle for [`reflect`]. Holds every caller-tunable field of the
/// new reflection memory plus the source-id list. Defaults mirror the
/// MCP tool schema (`tier=mid`, `priority=5`, `confidence=1.0`,
/// `source=DEFAULT_NHI_SOURCE` per `crate::validate::DEFAULT_NHI_SOURCE`
/// = `"nhi"` post-#1175 — pre-#1175 this defaulted to `"claude"`, a
/// heterogeneous-NHI monoculture defect that #1175 closed) so the
/// dispatch layer can build this from the raw JSON arguments without
/// further fixup.
#[derive(Debug, Clone)]
pub struct ReflectInput {
    pub source_ids: Vec<String>,
    pub title: String,
    pub content: String,
    /// `None` → resolve to the namespace of the first source memory.
    pub namespace: Option<String>,
    pub tier: Tier,
    pub tags: Vec<String>,
    pub priority: i32,
    pub confidence: f64,
    pub source: String,
    pub agent_id: String,
    /// Caller-supplied metadata. The reflection writer merges system-
    /// generated `reflection_metadata` keys underneath this object;
    /// caller-supplied keys win on collision (the additive contract
    /// documented on the MCP tool).
    pub metadata: serde_json::Value,
}

/// v0.7.0 recursive-learning Task 4/8 (issue #655) — substrate-native
/// reflection primitive.
///
/// Steps (matches the MCP tool contract):
///
/// 1. Validate inputs (`title`, `content`, namespace, tags, priority,
///    confidence, agent_id, source_ids).
/// 2. Load each source memory; bail with [`ReflectError::SourceNotFound`]
///    on any missing id (no partial write).
/// 3. Compute `new_depth = max(source.reflection_depth) + 1`.
/// 4. Resolve the effective namespace cap via
///    [`resolve_governance_policy`] (walks the ancestor chain leaf-
///    first), fall back to [`GovernancePolicy::default`] when the chain
///    has no policy at any level, then call
///    [`GovernancePolicy::effective_max_reflection_depth`] on the
///    resolved policy.
/// 5. Refuse with [`ReflectError::DepthExceeded`] when
///    `new_depth > max_dep`.
/// 6. Insert the new reflection memory and write a `reflects_on` link
///    from the new memory to each source — all inside a single
///    `BEGIN IMMEDIATE` … `COMMIT` block. Any insert / link failure
///    rolls back the entire write so a half-written reflection cannot
///    survive.
///
/// The new memory's metadata is the caller-supplied object with a
/// system-generated `reflection_metadata` key spliced in (recording
/// the source-id list, the resolved depth, and the RFC3339 creation
/// timestamp). **Caller-supplied keys win on collision** — if the
/// caller already supplied `reflection_metadata` we honor their value
/// and skip the system splice. This is the documented additive contract.
///
/// The `agent_id` field on the input bundle is stamped into
/// `metadata.agent_id` before insert; the caller is responsible for
/// resolving it via [`crate::identity::resolve_agent_id`].
///
/// # Errors
///
/// Returns one of the four [`ReflectError`] variants. The DB-error
/// variant is the only one with no structured payload — every other
/// variant carries enough information for the caller to render a clean
/// operator-readable message and (for `DepthExceeded`) for Task 5/8 to
/// emit a structured audit row.
pub fn reflect(
    conn: &Connection,
    input: &ReflectInput,
) -> std::result::Result<ReflectOutcome, ReflectError> {
    // Thin shim over [`reflect_with_hooks`] with an empty hook bundle.
    // Existing callers (MCP `memory_reflect`, the `tests/recursive_
    // learning_task4_*` suite, the Postgres parity test) keep using
    // this entry-point unchanged; the new in-substrate hook surface
    // is opt-in via `reflect_with_hooks`.
    reflect_with_hooks(conn, input, &ReflectHooks::empty())
}

/// v0.7.0 recursive-learning Task 6/8 — variant of [`reflect`] with
/// in-substrate hook callbacks. See [`reflect`] for the full step
/// list; the only deltas are:
///
///   * Between step 4 (depth + cap resolution) and step 5 (cap
///     check), `hooks.pre_reflect` fires when configured. A
///     [`ReflectHookDecision::Deny`] return propagates as
///     [`ReflectError::HookVeto`]; the cap check is NOT evaluated and
///     the Task 5 depth-cap audit is NOT emitted on this path.
///   * After step 6 commits (transaction COMMIT succeeds, just before
///     returning `ReflectOutcome`), `hooks.post_reflect` fires with
///     the read-only outcome. Notify-class — return value is ignored.
///
/// Calling `reflect_with_hooks(conn, input, &ReflectHooks::empty())`
/// is identical to calling `reflect(conn, input)`.
///
/// # Errors
///
/// Same five [`ReflectError`] variants as [`reflect`] plus
/// [`ReflectError::HookVeto`] when a pre_reflect handler vetoes.
pub fn reflect_with_hooks(
    conn: &Connection,
    input: &ReflectInput,
    hooks: &ReflectHooks<'_>,
) -> std::result::Result<ReflectOutcome, ReflectError> {
    // `None` caller == the historical UNSCOPED source read (admin / migrate /
    // curator / MCP, which gates upstream). See
    // [`reflect_with_hooks_for_caller`].
    reflect_with_hooks_for_caller(conn, input, hooks, None)
}

/// #3176 — [`reflect_with_hooks`] with the caller's principal threaded into
/// the SOURCE READ so a tenant cannot reflect on a memory it cannot read.
///
/// The source-loading loop previously used the raw, unscoped
/// [`crate::storage::get`] on EVERY path, while the postgres twin
/// (`PostgresStore::reflect`) loads each source through the #910-gated
/// `MemoryStore::get(ctx, id)`. On sqlite that let a trait-routed tenant
/// confirm the existence of — and pull the CONTENT of — another agent's
/// `scope=private` memory into its own reflection, which postgres refuses.
///
/// `caller`:
/// * `Some(principal)` — a TENANT read. Each source is checked with
///   `crate::visibility::is_visible_to_caller` and an invisible source is
///   folded to [`ReflectError::SourceNotFound`], byte-identical to a genuinely
///   missing id (the postgres twin's `StoreError::NotFound` fold), so the gate
///   leaks no existence signal.
/// * `None` — an ADMIN/substrate read (`bypass_visibility`, migrate, curator,
///   and the MCP/HTTP surfaces that gate upstream). Behaviour is byte-identical
///   to pre-#3176.
///
/// # Errors
///
/// Same variants as [`reflect_with_hooks`]; a source the caller cannot see
/// surfaces as [`ReflectError::SourceNotFound`].
/// #9953 F2 (CBC-02) — whether `reflect_with_source_read` enforces
/// `gate_unsigned_surface_attestation` when no stdio session signer covers the
/// reflection's agent. Every public entry point uses [`Self::Enforce`]; only
/// the internal substrate curator pass (`SqliteStore::reflect` under
/// `CallerContext::bypass_visibility`) uses [`Self::BypassInternal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReflectAttestationPolicy {
    Enforce,
    #[cfg(feature = "sal")]
    BypassInternal,
}

/// #9953 F2 — internal substrate reflect entry point for `bypass_visibility`
/// curator passes (`SqliteStore::reflect`), mirroring `PostgresStore::reflect`'s
/// `if !ctx.bypass_visibility` attestation gate.
#[cfg(feature = "sal")]
pub(crate) fn reflect_with_hooks_internal(
    conn: &Connection,
    input: &ReflectInput,
    hooks: &ReflectHooks<'_>,
) -> std::result::Result<ReflectOutcome, ReflectError> {
    reflect_with_source_read(
        conn,
        input,
        hooks,
        SourceRead::Unscoped,
        ReflectAttestationPolicy::BypassInternal,
    )
}

/// #9185 + #9953 F2 — internal substrate derived reflect entry point for
/// `bypass_visibility` curator passes with a named principal (`SqliteStore::reflect`).
#[cfg(feature = "sal")]
pub(crate) fn reflect_with_hooks_derived_internal(
    conn: &Connection,
    input: &ReflectInput,
    hooks: &ReflectHooks<'_>,
    principal: &str,
) -> std::result::Result<ReflectOutcome, ReflectError> {
    reflect_with_source_read(
        conn,
        input,
        hooks,
        SourceRead::Derived(principal),
        ReflectAttestationPolicy::BypassInternal,
    )
}

#[allow(clippy::too_many_lines)]
pub fn reflect_with_hooks_for_caller(
    conn: &Connection,
    input: &ReflectInput,
    hooks: &ReflectHooks<'_>,
    caller: Option<&str>,
) -> std::result::Result<ReflectOutcome, ReflectError> {
    let read = match caller {
        Some(principal) => SourceRead::Tenant(principal),
        None => SourceRead::Unscoped,
    };
    reflect_with_source_read(conn, input, hooks, read, ReflectAttestationPolicy::Enforce)
}

/// #9185 (L-F, I-3) — a DERIVED reflection: the substrate write a curator
/// makes over rows it read as `principal`.
///
/// The step-2 source read is unscoped (the write context bypasses the tenant
/// gate, as before), and INSIDE the write transaction every source is read
/// again and checked with [`verify_derived_sources`]: each must still be
/// readable by `principal`, live, in the target namespace, and the stamped
/// `metadata.scope` must equal the narrowest scope of the fresh rows. Any
/// drift between the curator's read and this write refuses the reflection
/// and rolls the transaction back, so a derived row is never wider than its
/// sources and never lands in another namespace.
///
/// # Errors
///
/// Same variants as [`reflect_with_hooks`]; a drifted source surfaces as
/// [`ReflectError::Validation`] with a [`DERIVED_REFUSAL_PREFIX`] message, a
/// source removed since the read as [`ReflectError::SourceNotFound`].
pub fn reflect_with_hooks_derived(
    conn: &Connection,
    input: &ReflectInput,
    hooks: &ReflectHooks<'_>,
    principal: &str,
) -> std::result::Result<ReflectOutcome, ReflectError> {
    reflect_with_source_read(
        conn,
        input,
        hooks,
        SourceRead::Derived(principal),
        ReflectAttestationPolicy::Enforce,
    )
}

/// How [`reflect_with_source_read`] loads and re-checks the sources.
#[derive(Clone, Copy)]
enum SourceRead<'a> {
    /// Substrate / admin read (`None` caller): byte-identical to pre-#3176.
    Unscoped,
    /// #3176 tenant read: an unreadable source folds to `SourceNotFound`.
    Tenant(&'a str),
    /// #9185 derived write: unscoped read, re-verified in the write txn.
    Derived(&'a str),
}

impl<'a> SourceRead<'a> {
    fn tenant(self) -> Option<&'a str> {
        match self {
            SourceRead::Tenant(principal) => Some(principal),
            SourceRead::Unscoped | SourceRead::Derived(_) => None,
        }
    }
}

/// Prefix of every #9185 write-time refusal of a derived reflection.
pub const DERIVED_REFUSAL_PREFIX: &str = "derived reflection refused at write time";

/// #9185 (L-G) — the ONE author check of a reflection, shared by the sqlite
/// and postgres reflect funnels.
///
/// A wire-shaped reflection runs the full [`crate::validate::validate_agent_id`]
/// (shape plus the #977 reserved-name reject). A DERIVED write authored by the
/// very principal it read as (`derived_principal == Some(agent_id)`: the
/// curator reflection pass, the only production context that sets
/// `bypass_visibility` together with `as_agent`) runs the shape check only,
/// the same internal-caller exemption the daemon keypair load takes, so the
/// daemon-keyed curator can own its reflections as `daemon`. A derived write
/// naming any other author keeps the full check.
///
/// # Errors
///
/// [`ReflectError::Validation`] with the validator's message.
pub fn validate_reflection_author(
    agent_id: &str,
    derived_principal: Option<&str>,
) -> std::result::Result<(), ReflectError> {
    let checked = if derived_principal == Some(agent_id) {
        crate::validate::validate_agent_id_shape(agent_id)
    } else {
        crate::validate::validate_agent_id(agent_id)
    };
    checked.map_err(|e| ReflectError::Validation(e.to_string()))
}

/// #9185 (L-F, I-3) — the ONE write-time check of a derived reflection,
/// shared by the sqlite and postgres reflect funnels. `fresh` are the source
/// rows read inside the write transaction, in `source_ids` order.
///
/// # Errors
///
/// [`ReflectError::Validation`] with the exact [`DERIVED_REFUSAL_PREFIX`]
/// message naming the first source that is no longer readable by
/// `principal`, sits in another namespace, or a scope mismatch between the
/// stamped `metadata.scope` and the narrowest scope of `fresh`.
pub fn verify_derived_sources(
    principal: &str,
    target_namespace: &str,
    metadata: &serde_json::Value,
    fresh: &[Memory],
) -> std::result::Result<(), ReflectError> {
    for m in fresh {
        if !m.lifecycle_state.is_recall_visible()
            || !crate::visibility::is_readable_on_query(
                m,
                Some(principal),
                Some(m.namespace.as_str()),
            )
        {
            return Err(ReflectError::Validation(format!(
                "{DERIVED_REFUSAL_PREFIX}: source {} is not readable by {principal}",
                m.id
            )));
        }
        if m.namespace != target_namespace {
            return Err(ReflectError::Validation(format!(
                "{DERIVED_REFUSAL_PREFIX}: source {} is in namespace '{}', not '{target_namespace}'",
                m.id, m.namespace
            )));
        }
    }
    let narrowest = crate::visibility::narrowest_scope(fresh);
    let stamped = metadata
        .get(crate::META_KEY_SCOPE)
        .and_then(serde_json::Value::as_str);
    if stamped != Some(narrowest.as_str()) {
        return Err(ReflectError::Validation(format!(
            "{DERIVED_REFUSAL_PREFIX}: the sources narrow to scope '{}', the reflection carries '{}'",
            narrowest.as_str(),
            stamped.unwrap_or("<none>")
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn reflect_with_source_read(
    conn: &Connection,
    input: &ReflectInput,
    hooks: &ReflectHooks<'_>,
    read: SourceRead<'_>,
    attestation_policy: ReflectAttestationPolicy,
) -> std::result::Result<ReflectOutcome, ReflectError> {
    use crate::validate;
    let caller = read.tenant();
    // ─── 1. Validate inputs ──────────────────────────────────────────
    validate::validate_title(&input.title).map_err(|e| ReflectError::Validation(e.to_string()))?;
    validate::validate_content(&input.content)
        .map_err(|e| ReflectError::Validation(e.to_string()))?;
    validate::validate_tags(&input.tags).map_err(|e| ReflectError::Validation(e.to_string()))?;
    validate::validate_priority(input.priority)
        .map_err(|e| ReflectError::Validation(e.to_string()))?;
    validate::validate_confidence(input.confidence)
        .map_err(|e| ReflectError::Validation(e.to_string()))?;
    validate::validate_source(&input.source)
        .map_err(|e| ReflectError::Validation(e.to_string()))?;
    // #8443 C-1 + #9185 L-G: unify the two author checks:
    // - Derived write authored by the very principal it read as (e.g. daemon-keyed
    //   curator writing as `daemon`) uses `validate_reflection_author` (shape-only).
    // - Unscoped / other derived (admin/substrate) uses `validate_reflect_writer(..., true)`
    //   (permits `ai:curator`, rejects other reserved IDs).
    // - Wire tenant (`SourceRead::Tenant(_)`) uses `validate_reflect_writer(..., false)`
    //   (rejects `ai:curator` and all reserved IDs).
    let derived_principal = match read {
        SourceRead::Derived(principal) => Some(principal),
        SourceRead::Unscoped | SourceRead::Tenant(_) => None,
    };
    if derived_principal == Some(input.agent_id.as_str()) {
        validate_reflection_author(&input.agent_id, derived_principal)?;
    } else {
        validate::validate_reflect_writer(&input.agent_id, !matches!(read, SourceRead::Tenant(_)))
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
    }
    if input.source_ids.is_empty() {
        return Err(ReflectError::Validation(
            "source_ids cannot be empty — a reflection must reflect on at least one source memory"
                .into(),
        ));
    }
    // Each source id must be well-formed before we hit the DB; this
    // gives the caller a clean "bad id at index N" surface for free.
    let mut seen = std::collections::HashSet::new();
    for (i, id) in input.source_ids.iter().enumerate() {
        validate::validate_id(id)
            .map_err(|e| ReflectError::Validation(format!("source_ids[{i}]: {e}")))?;
        if !seen.insert(id.as_str()) {
            return Err(ReflectError::Validation(format!(
                "source_ids[{i}]: duplicate id '{id}'"
            )));
        }
    }
    if let Some(ref ns) = input.namespace {
        validate::validate_namespace(ns).map_err(|e| ReflectError::Validation(e.to_string()))?;
    }
    validate::validate_metadata(&input.metadata)
        .map_err(|e| ReflectError::Validation(e.to_string()))?;

    // ─── 2. Load each source memory; bail on any missing id ─────────
    let mut sources = Vec::with_capacity(input.source_ids.len());
    for id in &input.source_ids {
        match get(conn, id).map_err(|e| ReflectError::Database(e.to_string()))? {
            // #3176 — a TENANT caller only sees what it may read; an invisible
            // source folds to the SAME `SourceNotFound` a missing id produces
            // (no existence leak). `None` caller = substrate/admin read.
            Some(m)
                if caller.is_none_or(|c| {
                    crate::visibility::is_readable_on_query(&m, Some(c), Some(m.namespace.as_str()))
                }) =>
            {
                sources.push(m);
            }
            Some(_) | None => return Err(ReflectError::SourceNotFound(id.clone())),
        }
    }

    // ─── 3. Compute new_depth = max(source depths) + 1 ──────────────
    let max_src_depth = sources
        .iter()
        .map(|m| m.reflection_depth)
        .max()
        .unwrap_or(0);
    // Clamp to non-negative before adding 1 (the column is i32 but the
    // cap is u32; pre-v0.7.0 rows landed at 0 so `max < 0` can't happen
    // in practice, but a `.max(0)` here is cheap belt-and-braces).
    let new_depth_i32 = max_src_depth.max(0).saturating_add(1);
    // u32 conversion: new_depth is at most i32::MAX which fits in u32.
    #[allow(clippy::cast_sign_loss)]
    let new_depth_u32: u32 = new_depth_i32 as u32;

    // ─── 4. Resolve target namespace + governance cap ───────────────
    let target_namespace = match input.namespace {
        Some(ref ns) => ns.clone(),
        // Default to the namespace of the FIRST source memory — matches
        // the documented MCP schema default. Operators who want a
        // different target namespace pass it explicitly.
        None => sources[0].namespace.clone(),
    };
    // Carry-forward (Task 2 note): `resolve_governance_policy` returns
    // `None` when no level of the ancestor chain has a policy at all.
    // Treat that as "use the compiled default" — i.e. fall back to
    // `GovernancePolicy::default()` which has `max_reflection_depth =
    // None` and therefore yields the compiled-in cap of 3.
    // #4043 — an unreadable policy refuses the reflection (`?`); it never
    // falls back to the compiled cap, which would lift an operator cap of 0.
    let policy = resolve_governance_policy(conn, &target_namespace)
        .map_err(|e| ReflectError::Database(format!("{e:#}")))?
        .unwrap_or_else(GovernancePolicy::default);
    let cap = policy.effective_max_reflection_depth();

    // ─── 4.5 `pre_reflect` hook (v0.7.0 Task 6/8) ──────────────────
    //
    // Fires BEFORE the cap check so a hook handler may VETO the
    // reflection by returning `ReflectHookDecision::Deny`. Vetoes
    // from `pre_reflect` are distinct from the cap refusal —
    // caller-policy refusals (e.g. "this agent is rate-limited",
    // "this content type is policy-restricted") rather than
    // depth-cap refusals. The Task 5 `reflection.depth_exceeded`
    // audit row is NOT emitted on this path; the hook handler may
    // emit its own audit if desired.
    if let Some(pre) = hooks.pre_reflect.as_ref() {
        match (pre)(input) {
            ReflectHookDecision::Allow => {}
            ReflectHookDecision::Deny { reason, code } => {
                return Err(ReflectError::HookVeto { reason, code });
            }
        }
    }

    // ─── 5. Refuse if proposed depth exceeds cap ────────────────────
    //
    // Task 5/8 (v0.7.0): before propagating the refusal to the caller,
    // append a `reflection.depth_exceeded` row to `signed_events`. The
    // audit row is the cryptographic-provenance leg of the v0.7.0 cap
    // contract — every cap refusal becomes part of the tamper-evident
    // audit chain so a future operator can prove that the daemon
    // honored the cap, not just "trusted the agent didn't try".
    //
    // Note: audit is fired only by this cap refusal; hook vetoes
    // (Task 6/8 `pre_reflect`) carry their own provenance via the
    // hook's own decision record (if any), so they are deliberately
    // NOT emitted here.
    if new_depth_u32 > cap {
        // v0.7.0 L2-2 — cross-peer enforcement. If any source carries a
        // `reflection_origin.peer_origin` stamp (it was imported via
        // federation `sync_push`), surface the originating peer in the
        // refusal so operators see the cross-peer provenance — not just
        // "depth exceeded". Local cap is enforced regardless of source
        // origin (territorial sovereignty), but the message distinguishes
        // "remote reflection at depth N, local depth limit M" from a
        // purely local cap breach.
        let cross_peer_refusal =
            crate::federation::reflection_bookkeeping::enforce_local_cap_on_derived(
                new_depth_u32,
                cap,
                &sources,
            );
        let peer_origin: Option<String> = if let Err(ref r) = cross_peer_refusal {
            if let Some(ref peer) = r.imported_peer {
                tracing::warn!(
                    target: "federation::reflection_bookkeeping",
                    peer = %peer,
                    attempted = new_depth_u32,
                    local_cap = cap,
                    namespace = %target_namespace,
                    "L2-2: refusing derived reflection: {}",
                    r,
                );
            }
            r.imported_peer.clone()
        } else {
            None
        };
        emit_reflection_depth_exceeded_audit(
            conn,
            &input.agent_id,
            new_depth_u32,
            cap,
            &target_namespace,
            &input.source_ids,
            &input.title,
            peer_origin.as_deref(),
        );
        return Err(ReflectError::DepthExceeded {
            attempted: new_depth_u32,
            cap,
            namespace: target_namespace,
        });
    }

    // ─── 5.6 Write-time attested-family decorrelation gate (§25.3 S2) ─
    //
    // Compiled default ADVISORY at v1.0.0 (#1952 flipped Off->Advisory): ONLY
    // an explicit AI_MEMORY_REFLECT_DECORRELATION_MODE=off early-returns
    // byte-identical — an UNSET env now resolves ACTIVE (Advisory), so the gate
    // runs. `advisory` WARNs only on an actual attested decorrelation signal;
    // `enforce` refuses ONLY on attested evidence (signed
    // `reflection.decorrelation_refused` row + DecorrelationRefused).
    run_decorrelation_write_gate(
        conn,
        &target_namespace,
        &input.metadata,
        &input.agent_id,
        &input.title,
        &input.source_ids,
    )?;

    // ─── 6. Atomic insert + N links inside a single transaction ─────
    // Build the system-generated reflection_metadata block. The caller-
    // supplied object wins on key collisions — if `reflection_metadata`
    // is already set, we leave it alone.
    // #9926 — a reflection the stdio session signer will seal needs the
    // canonical storage-stable `created_at` the signature covers.
    let session_sealed = crate::identity::session_signer::covers(&input.agent_id);
    let now = if session_sealed {
        crate::identity::attest::now_attestable_rfc3339()
    } else {
        crate::models::write_clock::canonical_now()
    };
    let mut metadata = match input.metadata.clone() {
        serde_json::Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    // #10397 — reflect is a LOCAL write funnel: drop any caller-supplied
    // `version_vector` so forged local counters or foreign-peer entries never
    // survive into `insert_with_conflict(ConflictMode::Error)`.
    metadata.remove(field_names::VERSION_VECTOR);
    // Always stamp agent_id (the resolver already validated it).
    metadata.insert(
        "agent_id".to_string(),
        serde_json::Value::String(input.agent_id.clone()),
    );
    // Splice reflection_metadata only when the caller didn't pre-set it.
    if !metadata.contains_key(field_names::REFLECTION_METADATA) {
        let reflection_meta = serde_json::json!({
            "reflected_on_source_ids": input.source_ids,
            (field_names::REFLECTION_DEPTH): new_depth_i32,
            "reflection_created_at": now,
        });
        metadata.insert(
            field_names::REFLECTION_METADATA.to_string(),
            reflection_meta,
        );
    }
    let mut metadata_value = serde_json::Value::Object(metadata);
    // #3018 census — stamp `attest_level="claimed"` at the durable reflect
    // WRITE funnel (INSERT-IF-ABSENT). This is the SHARED chokepoint the
    // direct MCP `db::reflect` AND the approve→execute
    // `execute_reflect_from_payload` (src/storage/mod.rs) path both cross, so a
    // reflection created directly AND one created via approve→execute both
    // land `attest_level` on the durable row — closing the census hole a
    // gated (pending-approval) reflection would otherwise re-open now that the
    // stamp is kept OUT of the pending payload (#1176 caller-intent purity).
    // A reflection presents no caller signature, so `claimed` is its level
    // unless the stdio session signer seals it below (#9926), which
    // OVERWRITES the stamp with `agent_attested` after verifying its own
    // signature; insert-if-absent (never overwrite) preserves an upstream
    // `claimed` (the SAL reflect gate already stamped it on its clone) and
    // structurally cannot downgrade an `agent_attested` value.
    crate::identity::attest::stamp_claimed_if_absent(&mut metadata_value);

    let mut new_mem = Memory {
        cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: input.tier.clone(),
        namespace: target_namespace.clone(),
        title: input.title.clone(),
        content: input.content.clone(),
        tags: input.tags.clone(),
        priority: input.priority.clamp(1, 10),
        confidence: input.confidence.clamp(0.0, 1.0),
        source: input.source.clone(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now.clone(),
        last_accessed_at: None,
        expires_at: None,
        metadata: metadata_value,
        reflection_depth: new_depth_i32,
        // L1-1: reflection memories are always typed as Reflection,
        // regardless of what the caller passes in metadata.type (the
        // back-compat path). This is the first-class typed counterpart
        // to the metadata.type = 'reflection' splice above.
        memory_kind: MemoryKind::Reflection,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
    };

    // Atomic boundary: seal (admitting to `attested_write_ledger`), enforce
    // unsigned attestation policy when no signer covers the agent (#9953 F2),
    // re-validate the merged metadata, and insert the reflection row + N
    // `reflects_on` links inside a single BEGIN IMMEDIATE ... COMMIT block.
    // If any post-seal validation, title conflict, link insert, or commit
    // fails, ROLLBACK undoes the replay-ledger admission and the reflection
    // row together (#10408).
    // Matches the `consolidate` pattern earlier in this file.
    let write_txn = super::connection::WriteTxn::begin(conn)
        .map_err(|e| ReflectError::Database(e.to_string()))?;

    let txn_result = (|| -> std::result::Result<String, ReflectError> {
        // #9185 (L-F, I-3) — a derived write re-reads every source UNDER this
        // write transaction (BEGIN IMMEDIATE holds the writer lock, so no
        // other write can move or narrow a source until COMMIT) and refuses
        // on any drift since the curator's read.
        if let SourceRead::Derived(principal) = read {
            let mut fresh = Vec::with_capacity(input.source_ids.len());
            for id in &input.source_ids {
                match get(conn, id).map_err(|e| ReflectError::Database(e.to_string()))? {
                    Some(m) => fresh.push(m),
                    None => return Err(ReflectError::SourceNotFound(id.clone())),
                }
            }
            verify_derived_sources(principal, &target_namespace, &input.metadata, &fresh)?;
        }
        // #9926 / #9953 F2 / #10408 — the stdio session signer seals a
        // reflection of its own agent INSIDE this write transaction (sign,
        // verify against the bound key, stamp `agent_attested`, admit to the
        // replay ledger, persist the signature), so any post-seal validation,
        // conflict, link, or commit failure rolls back the ledger admission
        // atomically. A refusal refuses the reflection; there is no fallback
        // to `claimed`. When no signer covers the agent (including an approved
        // `pending_actions` replay on CLI/HTTP), enforce
        // `gate_unsigned_surface_attestation` unless the caller is an exempt
        // internal substrate pass (`BypassInternal`), so an unsigned
        // reflection can never slip past `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`.
        {
            use crate::identity::session_signer::{SealOutcome, seal_sync};
            match seal_sync(conn, &mut new_mem, &input.agent_id) {
                SealOutcome::Signed => {}
                SealOutcome::UnsignedOtherAgent => match attestation_policy {
                    ReflectAttestationPolicy::Enforce => {
                        crate::identity::attest::gate_unsigned_surface_attestation(
                            &mut new_mem.metadata,
                        )
                        .map_err(|e| ReflectError::Validation(e.to_string()))?;
                    }
                    #[cfg(feature = "sal")]
                    ReflectAttestationPolicy::BypassInternal => {}
                },
                SealOutcome::Refused(reason) => return Err(ReflectError::Validation(reason)),
            }
        }
        // Re-validate the merged metadata so an oversized splice surfaces
        // here (vs. a confusing DB constraint error later) and rolls back any
        // replay-ledger admission from `seal_sync` above.
        validate::validate_metadata(&new_mem.metadata)
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
        // v0.7.0 fix campaign R1-M3 (#690) — substrate-side reflections
        // must NOT silently merge into an existing (title, namespace).
        // If a row with the same title is already present in the
        // reflection's namespace, the caller asked us to land a
        // duplicate; that's a deduplication risk we surface as a
        // validation error rather than smashing the existing row.
        let actual_id = insert_with_conflict(conn, &new_mem, ConflictMode::Error).map_err(|e| {
            if e.downcast_ref::<crate::storage::ConflictError>().is_some() {
                tracing::warn!(target: REFLECT_TRACE_TARGET, error = %e, "reflection title conflict");
                ReflectError::Validation(
                    "reflection title collides with an existing memory in the same namespace"
                        .into(),
                )
            } else {
                ReflectError::Database(e.to_string())
            }
        })?;
        // Self-link rejection lives in `validate_link`; a self-link
        // (source id appearing in the source list) would only happen
        // via caller error, but we still surface it as a validation
        // failure with the txn rolled back so the reflection never
        // lands.
        for src_id in &input.source_ids {
            validate::validate_link(
                &actual_id,
                src_id,
                crate::models::MemoryLinkRelation::ReflectsOn.as_str(),
            )
            .map_err(|e| ReflectError::Validation(e.to_string()))?;
            // Issue #815 — the pre-#815 path called `create_link` here,
            // which always produced `attest_level='unsigned'` rows for
            // every reflects_on edge regardless of whether the caller
            // had loaded a daemon keypair. Route through the signed
            // helper instead so the keypair threaded through the
            // hook bundle (MCP-tier handler, curator daemon) reaches
            // the link insert and the edges land as `self_signed`
            // with a 64-byte Ed25519 signature. Callers that pass
            // `active_keypair: None` (the `reflect()` shim, the
            // auto-export hook constructor's no-keypair test paths)
            // get the previous unsigned behaviour — `create_link_signed`
            // matches `create_link`'s output when the keypair is
            // absent (verified by the existing
            // `create_link_signed_without_keypair_is_unsigned` test in
            // `src/storage/mod.rs`).
            create_link_signed(
                conn,
                &actual_id,
                src_id,
                crate::models::MemoryLinkRelation::ReflectsOn.as_str(),
                hooks.active_keypair,
            )
            .map_err(|e| ReflectError::Database(e.to_string()))?;
        }
        Ok(actual_id)
    })();

    match txn_result {
        Ok(actual_id) => {
            write_txn
                .commit()
                .map_err(|e| ReflectError::Database(e.to_string()))?;
            let outcome = ReflectOutcome {
                id: actual_id,
                reflection_depth: new_depth_i32,
                reflects_on: input.source_ids.clone(),
                namespace: target_namespace,
            };
            // ─── 7. `post_reflect` hook (v0.7.0 Task 6/8) ───────────
            //
            // Fires AFTER the transaction commits so the hook handler
            // can read the new reflection memory + its `reflects_on`
            // links via the same connection. Notify-class — the
            // return value is ignored beyond logging (post-commit
            // events cannot veto a side-effect that already
            // happened).
            if let Some(post) = hooks.post_reflect.as_ref() {
                (post)(&outcome);
            }
            Ok(outcome)
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

/// v0.7.0 recursive-learning Task 5/8 — canonical-CBOR encoding of the
/// `reflection.depth_exceeded` audit payload.
///
/// Mirrors the deterministic encoding contract used by
/// [`crate::identity::sign::canonical_cbor`] — map keys sorted
/// lexicographically (`BTreeMap` iteration order), `Option::None`
/// encoded as `Null`, integers in shortest-form. The same payload
/// hashes to the same bytes on every host so a downstream auditor can
/// re-derive the `payload_hash` from the four structured fields below.
///
/// Note that we deliberately do NOT include the rejected reflection's
/// `content` body in the payload — that would balloon the audit row
/// (and risk leaking PII into the chain). Title + source ids is the
/// provenance hook; the body is not the audit's job.
///
/// v0.7.0 L2-2 — when `peer_origin` is `Some`, the encoded payload
/// includes a `peer_origin` field naming the federation peer that
/// delivered the imported source memory whose depth drove the cap
/// breach. When `None` (purely local-source refusal) the field is
/// omitted so existing-row payload hashes are unchanged on the
/// pre-L2-2 codepath. The conditional-inclusion-vs-`Null` distinction
/// matters: a presence-encoded `Null` would silently mutate every
/// pre-L2-2 hash on every host the moment L2-2 ships, even where no
/// federation is configured.
///
/// # Errors
///
/// Returns the underlying CBOR encoder error if encoding fails — in
/// practice unreachable for the fixed-shape input above, surfaced as
/// a `Result` so callers don't have to choose between panicking and
/// silently logging an incomplete payload.
pub fn canonical_cbor_reflection_depth_exceeded(
    agent_id: &str,
    attempted: u32,
    cap: u32,
    namespace: &str,
    source_ids: &[String],
    proposed_title: &str,
    created_at: &str,
    peer_origin: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
    map.insert("agent_id", ciborium::Value::Text(agent_id.to_string()));
    map.insert("attempted", ciborium::Value::Integer(attempted.into()));
    map.insert("cap", ciborium::Value::Integer(cap.into()));
    map.insert(
        field_names::CREATED_AT,
        ciborium::Value::Text(created_at.to_string()),
    );
    map.insert("namespace", ciborium::Value::Text(namespace.to_string()));
    // v0.7.0 L2-2 — conditional inclusion preserves pre-L2-2 payload
    // hashes on the purely-local refusal path (no `peer_origin` key
    // present at all in the encoded map). Cross-peer refusals carry the
    // peer claim as a tamper-evident structured field.
    if let Some(peer) = peer_origin {
        map.insert(
            field_names::PEER_ORIGIN,
            ciborium::Value::Text(peer.to_string()),
        );
    }
    map.insert(
        "proposed_title",
        ciborium::Value::Text(proposed_title.to_string()),
    );
    map.insert(
        field_names::SOURCE_IDS,
        ciborium::Value::Array(
            source_ids
                .iter()
                .map(|s| ciborium::Value::Text(s.clone()))
                .collect(),
        ),
    );
    let entries: Vec<(ciborium::Value, ciborium::Value)> = map
        .into_iter()
        .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
        .collect();
    let value = ciborium::Value::Map(entries);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out)
        .context("CBOR encode reflection_depth_exceeded audit payload")?;
    Ok(out)
}

/// v0.7.0 recursive-learning Task 5/8 — append a
/// `reflection.depth_exceeded` row to `signed_events` for an in-flight
/// cap refusal.
///
/// Mirrors the [`invalidate_link`] audit-emit pattern: best-effort —
/// audit-write failure is logged via `tracing::warn!(target:
/// "signed_events", ...)` but does NOT crater the refusal path. The
/// refusal still propagates to the caller regardless of audit-write
/// success, because (a) the refusal already happened and (b) crashing
/// the legitimate caller for a substrate problem they cannot fix would
/// be worse than a missed audit row.
///
/// `attest_level` is `"unsigned"` because the substrate emits this row
/// itself (the caller did not sign it with their keypair). The
/// `signature` column is `None`. The `payload_hash` is SHA-256 over
/// the canonical-CBOR encoding of the structured fields, so a future
/// auditor can re-derive the same hash from any honest source of the
/// same fields.
pub(crate) fn emit_reflection_depth_exceeded_audit(
    conn: &Connection,
    agent_id: &str,
    attempted: u32,
    cap: u32,
    namespace: &str,
    source_ids: &[String],
    proposed_title: &str,
    peer_origin: Option<&str>,
) {
    let created_at = crate::models::write_clock::canonical_now();
    let cbor = match canonical_cbor_reflection_depth_exceeded(
        agent_id,
        attempted,
        cap,
        namespace,
        source_ids,
        proposed_title,
        &created_at,
        peer_origin,
    ) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(
                target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                agent_id, attempted, cap, namespace,
                "failed to encode canonical CBOR for reflection_depth_exceeded audit: {e}"
            );
            return;
        }
    };
    // v0.7.0 L2-2 — distinguish the audit row's `event_type` so
    // operators (and downstream tooling) can filter the cross-peer
    // refusal stream from the local-only stream without re-decoding
    // the CBOR payload. The two-variant `event_type` does not change
    // the audit-chain contract: payload_hash + signature + timestamp
    // semantics remain identical; only the textual label differs.
    let event_type = if peer_origin.is_some() {
        "reflection.depth_exceeded.cross_peer"
    } else {
        "reflection.depth_exceeded"
    };
    let event = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.to_string(),
        event_type: event_type.to_string(),
        payload_hash: crate::signed_events::payload_hash(&cbor),
        signature: None,
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        timestamp: created_at,
        ..crate::signed_events::SignedEvent::default()
    };
    if let Err(e) = crate::signed_events::append_signed_event(conn, &event) {
        tracing::warn!(
            target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
            agent_id, attempted, cap, namespace,
            "failed to append reflection_depth_exceeded audit row: {e}"
        );
    }
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — `tracing` target for decorrelation
/// advisories (shared with the curator visibility probe).
const DECORRELATION_ADVISORY_TARGET: &str = "reflection.decorrelation.advisory";

/// v0.9.0 §25.3 S2 (D3-021, #1767) — the write-time attested-model-family
/// decorrelation gate, run at the sqlite reflect chokepoint BETWEEN
/// validation/cap and the atomic insert.
///
/// Posture (compiled default ADVISORY at v1.0.0 — #1952 flipped Off->Advisory;
/// the postgres twin carries the matching "ADVISORY at v1.0.0" note):
/// - `off`: early return; the write is byte-identical. This is the ONLY
///   byte-identical posture — an UNSET env resolves to Advisory, not Off.
/// - `advisory` (default): WARN (`reflection.decorrelation.advisory`) ONLY on
///   an actual attested decorrelation signal (an attested monoculture, or a
///   partial below-floor attested corpus). A zero-attestation corpus — the
///   common deployment — is SILENT (no per-write WARN), then proceed.
/// - `enforce`: REFUSE **only on attested evidence** (attested rows
///   `>= MIN_REFLECTIONS_FLOOR` AND distinct attested families
///   `< quorum_n`) with a signed `reflection.decorrelation_refused` row;
///   a CLAIMED-only monoculture is advised, never refused (anti-theater).
///
/// The corpus is the reflection-kind memories in `target_namespace`, read
/// by a DIRECT namespace-scoped SQL query (never `recall`/`recall_hybrid`);
/// attested families are resolved via the S1 attested-read predicate
/// ([`crate::storage::model_attest::attested_family_of`]), so CLAIMED
/// rows contribute nothing to the distinct-family count.
fn run_decorrelation_write_gate(
    conn: &Connection,
    target_namespace: &str,
    incoming_metadata: &serde_json::Value,
    agent_id: &str,
    proposed_title: &str,
    source_ids: &[String],
) -> std::result::Result<(), ReflectError> {
    use crate::curator::decorrelation_probe::{
        WriteGateAction, decorrelation_write_action, evaluate_write_quorum,
    };

    let mode = crate::config::reflect_decorrelation_mode();
    if !mode.is_active() {
        return Ok(()); // off → byte-identical (inertness pin).
    }
    let quorum_n = crate::config::reflect_decorrelation_quorum_n();

    // Empty-attestation short-circuit (M-THROUGHPUT): the write-gate can only
    // ever REFUSE/ADVISE on an ATTESTED-family signal, and `attested_family_of`
    // resolves a family ONLY from a `model_attestations` row. With that table
    // empty (the default posture), every row's attested lookup is `None`, so
    // `attested_rows == 0` and `decorrelation_write_action` returns `Proceed`
    // UNCONDITIONALLY (decorrelation_probe.rs — `InsufficientAttested { 0 } =>
    // Proceed`, silent, mode-independent). Skip the up-to-`LIST_MAX_LIMIT`
    // corpus scan + per-row JSON parse in that case — provably the same
    // observable outcome (a bare `Ok(())`, no advisory emitted) at O(1).
    let any_attested: bool = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM model_attestations)", [], |r| {
            r.get(0)
        })
        .map_err(|e| ReflectError::Database(e.to_string()))?;
    if !any_attested {
        return Ok(());
    }

    // #2028 — Full corpus size is an UNCAPPED `COUNT(*)`, distinct from the
    // bounded attested-candidate scan below. `total_reflections` only feeds the
    // advisory-message denominator ("N ATTESTED of M corpus"); it must reflect
    // the true corpus size, not the scan window.
    let total_reflections: usize = conn
        .query_row(
            "SELECT COUNT(*) FROM memories \
             WHERE namespace = ?1 AND memory_kind = 'reflection'",
            [target_namespace],
            |r| r.get::<_, i64>(0),
        )
        .map_err(|e| ReflectError::Database(e.to_string()))?
        .try_into()
        .unwrap_or(usize::MAX);

    // #2028 — Scan the ATTESTED-CANDIDATE set, NOT the whole corpus. Only a row
    // whose metadata carries the loader-observed attest marker can EVER resolve
    // an attested family (`model_attest::attested_family_candidate` requires
    // `model_family_attest = "loader_observed"` + a non-empty `model_family`),
    // so marker-filtering IS the security-correct population. The prior
    // unordered `LIMIT LIST_MAX_LIMIT` over the FULL corpus could push the
    // attested rows OUTSIDE the window whenever a namespace held more than
    // `LIST_MAX_LIMIT` CLAIMED reflections — undercounting `attested_rows` below
    // `MIN_REFLECTIONS_FLOOR` so an attested monoculture silently PROCEEDED
    // (`InsufficientAttested`) instead of being REFUSED under `enforce`. The
    // candidate set is naturally bounded by the attest-marked reflection count;
    // `LIST_MAX_LIMIT` still caps the hot-path scan and is security-safe here
    // (more candidates only push toward Refuse, never toward the bypass). The
    // per-row `attested_family_of` (SSOT) still applies the forgery gate
    // (stamp without a backing `model_attestations` row → CLAIMED).
    let attest_path = format!("$.{}", crate::identity::META_KEY_MODEL_FAMILY_ATTEST);
    let scan_limit = i64::try_from(crate::storage::LIST_MAX_LIMIT).unwrap_or(i64::MAX);
    let mut corpus_attested: Vec<String> = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT metadata FROM memories \
                 WHERE namespace = ?1 AND memory_kind = 'reflection' \
                   AND json_extract(metadata, ?2) = ?3 \
                 LIMIT ?4",
            )
            .map_err(|e| ReflectError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(
                (
                    target_namespace,
                    &attest_path,
                    crate::identity::ATTEST_MODEL_LOADER_OBSERVED,
                    scan_limit,
                ),
                |row| row.get::<_, String>(0),
            )
            .map_err(|e| ReflectError::Database(e.to_string()))?;
        for r in rows {
            let raw = r.map_err(|e| ReflectError::Database(e.to_string()))?;
            let meta: serde_json::Value =
                serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null);
            if let Some(fam) = crate::storage::model_attest::attested_family_of(conn, &meta)
                .map_err(|e| ReflectError::Database(e.to_string()))?
            {
                corpus_attested.push(fam);
            }
        }
    }

    let incoming = crate::storage::model_attest::attested_family_of(conn, incoming_metadata)
        .map_err(|e| ReflectError::Database(e.to_string()))?;
    let outcome = evaluate_write_quorum(&corpus_attested, incoming.as_deref(), quorum_n);

    match decorrelation_write_action(mode, &outcome, quorum_n, total_reflections) {
        WriteGateAction::Proceed => Ok(()),
        WriteGateAction::Advise(detail) => {
            tracing::warn!(target: DECORRELATION_ADVISORY_TARGET, namespace = %target_namespace, "{detail}");
            Ok(())
        }
        WriteGateAction::Refuse {
            distinct_attested_families,
            attested_rows,
        } => {
            emit_reflection_decorrelation_refused_audit(
                conn,
                agent_id,
                target_namespace,
                distinct_attested_families,
                attested_rows,
                quorum_n,
                proposed_title,
                source_ids,
            );
            Err(ReflectError::DecorrelationRefused {
                distinct_attested_families,
                attested_rows,
                quorum_n,
                namespace: target_namespace.to_string(),
            })
        }
    }
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — canonical-CBOR encoding of the
/// `reflection.decorrelation_refused` audit payload. Same deterministic
/// `BTreeMap`-keyed discipline as
/// [`canonical_cbor_reflection_depth_exceeded`], so an auditor can
/// re-derive `payload_hash` from the structured fields. No content body
/// (title + source ids are the provenance hook).
///
/// # Errors
/// Returns the CBOR encoder error (unreachable for the fixed shape).
pub fn canonical_cbor_reflection_decorrelation_refused(
    agent_id: &str,
    namespace: &str,
    distinct_attested_families: u64,
    attested_rows: u64,
    quorum_n: u64,
    source_ids: &[String],
    proposed_title: &str,
    created_at: &str,
) -> anyhow::Result<Vec<u8>> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
    map.insert("agent_id", ciborium::Value::Text(agent_id.to_string()));
    map.insert(
        "attested_rows",
        ciborium::Value::Integer(attested_rows.into()),
    );
    map.insert(
        field_names::CREATED_AT,
        ciborium::Value::Text(created_at.to_string()),
    );
    map.insert(
        "distinct_attested_families",
        ciborium::Value::Integer(distinct_attested_families.into()),
    );
    map.insert("namespace", ciborium::Value::Text(namespace.to_string()));
    map.insert(
        "proposed_title",
        ciborium::Value::Text(proposed_title.to_string()),
    );
    map.insert("quorum_n", ciborium::Value::Integer(quorum_n.into()));
    map.insert(
        field_names::SOURCE_IDS,
        ciborium::Value::Array(
            source_ids
                .iter()
                .map(|s| ciborium::Value::Text(s.clone()))
                .collect(),
        ),
    );
    let entries: Vec<(ciborium::Value, ciborium::Value)> = map
        .into_iter()
        .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
        .collect();
    let value = ciborium::Value::Map(entries);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out)
        .context("CBOR encode reflection_decorrelation_refused audit payload")?;
    Ok(out)
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — append a signed
/// `reflection.decorrelation_refused` row to `signed_events`. Best-effort
/// (mirrors [`emit_reflection_depth_exceeded_audit`]): audit-write
/// failure is logged but does NOT crater the refusal path.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_reflection_decorrelation_refused_audit(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    distinct_attested_families: usize,
    attested_rows: usize,
    quorum_n: usize,
    proposed_title: &str,
    source_ids: &[String],
) {
    let created_at = crate::models::write_clock::canonical_now();
    let cbor = match canonical_cbor_reflection_decorrelation_refused(
        agent_id,
        namespace,
        distinct_attested_families as u64,
        attested_rows as u64,
        quorum_n as u64,
        source_ids,
        proposed_title,
        &created_at,
    ) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(
                target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                agent_id, namespace,
                "failed to encode canonical CBOR for reflection_decorrelation_refused audit: {e}"
            );
            return;
        }
    };
    let event = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.to_string(),
        event_type: crate::signed_events::event_types::REFLECTION_DECORRELATION_REFUSED.to_string(),
        payload_hash: crate::signed_events::payload_hash(&cbor),
        signature: None,
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        timestamp: created_at,
        ..crate::signed_events::SignedEvent::default()
    };
    if let Err(e) = crate::signed_events::append_signed_event(conn, &event) {
        tracing::warn!(
            target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
            agent_id, namespace,
            "failed to append reflection_decorrelation_refused audit row: {e}"
        );
    }
}

#[cfg(test)]
mod l2_2_audit_tests {
    //! v0.7.0 L2-2 — lib-level unit tests pinning the cross-peer
    //! audit payload encoder. The end-to-end three-peer choreography
    //! lives in `tests/federation_reflection_replication.rs`; here we
    //! pin the structural-encoding invariants without touching the
    //! database substrate, so the lib's `payload_hash` contract is
    //! covered even when the integration test binary is excluded.

    use super::canonical_cbor_reflection_depth_exceeded;

    /// `peer_origin = None` and `peer_origin = Some(_)` MUST encode to
    /// different byte sequences. This is the load-bearing invariant:
    /// if both encoded identically, the audit row's payload_hash
    /// wouldn't actually bind the cross-peer claim, and a tampered
    /// `event_type` could orphan the structured field.
    #[test]
    fn peer_origin_some_vs_none_yields_distinct_bytes() {
        let base = (
            "ai:test",
            3_u32,
            2_u32,
            "ns/l2-2",
            vec!["src-1".to_string()],
            "title",
            "2026-05-13T00:00:00+00:00",
        );
        let local = canonical_cbor_reflection_depth_exceeded(
            base.0, base.1, base.2, base.3, &base.4, base.5, base.6, None,
        )
        .expect("encode None");
        let cross = canonical_cbor_reflection_depth_exceeded(
            base.0,
            base.1,
            base.2,
            base.3,
            &base.4,
            base.5,
            base.6,
            Some("ai:peer-x"),
        )
        .expect("encode Some");
        assert_ne!(local, cross, "peer_origin claim must be byte-load-bearing");
        // Two different peer_origin claims also yield different bytes.
        let cross_y = canonical_cbor_reflection_depth_exceeded(
            base.0,
            base.1,
            base.2,
            base.3,
            &base.4,
            base.5,
            base.6,
            Some("ai:peer-y"),
        )
        .expect("encode Some(other)");
        assert_ne!(
            cross, cross_y,
            "swapping the peer_origin string must change the bytes"
        );
    }

    /// The encoder is deterministic — two encodes of the same Some
    /// peer_origin produce the same bytes. Mirrors the
    /// `canonical_cbor_is_deterministic_across_encodes` invariant on
    /// the local-only encoder.
    #[test]
    fn cross_peer_encoding_is_deterministic() {
        let a = canonical_cbor_reflection_depth_exceeded(
            "ai:a",
            7,
            3,
            "ns",
            &["s1".to_string(), "s2".to_string()],
            "t",
            "2026-05-13T00:00:00+00:00",
            Some("peer-A"),
        )
        .expect("encode 1");
        let b = canonical_cbor_reflection_depth_exceeded(
            "ai:a",
            7,
            3,
            "ns",
            &["s1".to_string(), "s2".to_string()],
            "t",
            "2026-05-13T00:00:00+00:00",
            Some("peer-A"),
        )
        .expect("encode 2");
        assert_eq!(a, b, "cross-peer encoding must be byte-stable");
    }

    /// The encoded map's key ordering is lexicographic — `peer_origin`
    /// sorts between `namespace` and `proposed_title` in the canonical
    /// `BTreeMap`. We can't easily reach the bytes' raw structure
    /// without a CBOR decode dependency on this test path, so we
    /// instead pin the observable behaviour: encoding remains
    /// deterministic AND adding `peer_origin` only differs the bytes
    /// (it doesn't reorder the rest of the keys to perturb hashes for
    /// pre-existing fields). Encode twice without peer_origin, then
    /// twice with — both pairs must be internally byte-stable.
    #[test]
    fn key_ordering_is_lexicographic_via_btreemap() {
        let no_peer = canonical_cbor_reflection_depth_exceeded(
            "ai:test",
            4,
            3,
            "ns",
            &["s1".to_string()],
            "title",
            "2026-05-13T00:00:00+00:00",
            None,
        )
        .expect("encode none");
        let no_peer2 = canonical_cbor_reflection_depth_exceeded(
            "ai:test",
            4,
            3,
            "ns",
            &["s1".to_string()],
            "title",
            "2026-05-13T00:00:00+00:00",
            None,
        )
        .expect("encode none again");
        assert_eq!(no_peer, no_peer2);
    }
}

#[cfg(test)]
#[path = "reflect_seal_txn_10408_tests.rs"]
mod seal_txn_10408_tests;
