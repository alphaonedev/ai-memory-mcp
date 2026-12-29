// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Reflection family — the substrate-native recursive-learning
//! primitive (v0.7.0 Tasks 4/5/6 of the recursive-learning epic).
//! v0.7.0 L0.5-3 extracted `ReflectError`, `ReflectOutcome`,
//! `ReflectHookDecision`, `ReflectHooks`, `ReflectInput`, `reflect`,
//! `reflect_with_hooks`, `canonical_cbor_reflection_depth_exceeded`,
//! and `emit_reflection_depth_exceeded_audit` out of `src/db.rs` into
//! this sub-module. Pure refactor — semantics unchanged.

use crate::models::ConfidenceSource;
use crate::models::field_names;
use chrono::Utc;
use rusqlite::Connection;

use crate::models::{GovernancePolicy, Memory, MemoryKind};

/// #3638 — ONE named tracing target for every reflection diagnostic, on both
/// the storage and MCP sides, so the refusal detail an operator needs is
/// filterable by a single stable target instead of a magic string repeated at
/// each emit site.
pub const REFLECT_TRACE_TARGET: &str = "mcp.reflect";

use super::{
    ConflictMode, create_link_signed, get, insert_with_conflict, resolve_governance_policy,
};

mod audit_and_decorrelation;
pub use crate::store::sal_reflect::decorrelation_quorum;
mod types;

pub use self::audit_and_decorrelation::emit_reflection_depth_exceeded_audit;
use self::audit_and_decorrelation::run_decorrelation_write_gate;
pub use self::audit_and_decorrelation::{
    canonical_cbor_reflection_decorrelation_refused, canonical_cbor_reflection_depth_exceeded,
};
pub use self::types::{
    ReflectError, ReflectHookDecision, ReflectHooks, ReflectInput, ReflectOutcome,
};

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
pub fn reflect_with_hooks_internal(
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
pub fn reflect_with_hooks_derived_internal(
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

pub use crate::models::vocab::DERIVED_REFUSAL_PREFIX;
pub use crate::store::sal_reflect::{validate_reflection_author, verify_derived_sources};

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
        let cross_peer_refusal = crate::models::reflection_cap::enforce_local_cap_on_derived(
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
        // Best-effort refusal audit: the reflection is ALREADY being refused
        // (`Err(ReflectError::DepthExceeded)` — zero DB write occurs), so an
        // audit-table outage must warn rather than mask the typed cap refusal.
        audit_and_decorrelation::emit_reflection_depth_exceeded_audit(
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
        Utc::now().to_rfc3339()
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
    // v1.1.0 (#10838 + @cape-muse) — min-confidence AND sticky AuthorityOrigin
    // + TrustTier propagation across `memory_reflect` (full parity with
    // `consolidate.rs:235`). A reflection can NEVER launder 0.3 hedged inputs
    // into a 0.95 claim, nor launder `ExternalUntrusted` / `PeerAgent` taint
    // into `VerifiedEvidence` / `OperatorDirective`.
    let min_source_confidence = sources
        .iter()
        .map(|m| m.confidence)
        .reduce(f64::min)
        .unwrap_or(crate::models::DEFAULT_CONFIDENCE);
    let effective_confidence = input.confidence.clamp(0.0, 1.0).min(min_source_confidence);
    let propagated_trust = crate::trust::TrustTier::min_over(
        sources
            .iter()
            .map(|m| crate::trust::TrustTier::of_metadata(&m.metadata)),
    );
    if let Some(obj) = metadata_value.as_object_mut() {
        obj.insert(
            crate::trust::PROPAGATED_TRUST_KEY.to_string(),
            serde_json::Value::String(propagated_trust.as_str().to_string()),
        );
    }
    let requested_origin = input
        .metadata
        .get(field_names::AUTHORITY_ORIGIN)
        .and_then(serde_json::Value::as_str)
        .map(str::parse::<crate::models::AuthorityOrigin>)
        .transpose()
        .map_err(ReflectError::Validation)?
        .unwrap_or(crate::models::AuthorityOrigin::AgentInference);
    let is_operator =
        matches!(read, SourceRead::Unscoped) || crate::identity::is_admin_agent(&input.agent_id);
    crate::models::validate_authority_origin_write(requested_origin, is_operator)
        .map_err(ReflectError::Validation)?;
    let effective_authority_origin = crate::models::AuthorityOrigin::propagate_derived(
        requested_origin,
        sources.iter().map(|m| m.authority_origin),
    );

    let mut new_mem = Memory {
        cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
        valid_from: None,
        valid_until: None,
        authority_origin: effective_authority_origin,
        falsifiers: Vec::new(),
        id: uuid::Uuid::new_v4().to_string(),
        tier: input.tier.clone(),
        namespace: target_namespace.clone(),
        title: input.title.clone(),
        content: input.content.clone(),
        tags: input.tags.clone(),
        priority: input.priority.clamp(1, 10),
        confidence: effective_confidence,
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
            use crate::identity::session_signer::SealOutcome;
            match crate::storage::session_signer::seal_sync(conn, &mut new_mem, &input.agent_id) {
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
            // #10830 (`S3-P2-4`) — fail closed on unsigned `reflects_on` edges
            // when strict attestation (`AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` /
            // `asi-hard`) is enabled.
            if crate::identity::attest::global_strict_attestation_enabled()
                && hooks.active_keypair.is_none_or(|kp| !kp.can_sign())
            {
                return Err(ReflectError::Validation(
                    crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE.to_string(),
                ));
            }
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

#[cfg(test)]
mod l2_2_audit_tests;

#[cfg(test)]
#[path = "reflect_seal_txn_10408_tests.rs"]
mod seal_txn_10408_tests;
