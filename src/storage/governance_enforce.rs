// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #2503 — what ONE level of the namespace chain contributes to governance
/// resolution. Replaces the pre-#2503 `Option<GovernancePolicy>`, which
/// collapsed three materially different states into one `None`.
///
/// The collapse WAS the vulnerability: a namespace with no configuration at
/// all and a namespace whose operator-configured standard had been reaped were
/// indistinguishable, so both fell through the walk to allow-on-silence
/// (#1569). Splitting `Severed` out is what lets the resolver tell "nobody
/// governed this" from "somebody governed this and the policy is gone".
#[derive(Debug)]
enum NamespaceLevel {
    /// No `namespace_meta` row, or a row whose standard carries no
    /// `metadata.governance`. Contributes nothing; the walk continues. This is
    /// the documented allow-on-silence branch and is UNCHANGED by #2503.
    NoPolicy,
    /// A `namespace_meta` row EXISTS but its standard cannot be resolved —
    /// `standard_id IS NULL` (severed by a reap, see
    /// [`sever_namespace_standards`]) or non-NULL but naming a memory that no
    /// longer exists (a legacy dangle predating #2503, or one produced by a
    /// raw out-of-band `DELETE`) — OR (#4285, reverses #1384) resolves to a
    /// standard whose `metadata.governance` fails the typed deserialise. All
    /// mean the same thing: an operator deliberately governed this namespace
    /// and the policy is gone.
    Severed,
    /// A resolved, parsed policy. Most-specific wins; the walk stops here.
    Policy(Box<GovernancePolicy>),
}

/// #2503 — read a single chain level, distinguishing SEVERED from ABSENT.
///
/// Deliberately probes `namespace_meta` directly rather than reusing
/// [`get_namespace_standard`], whose contract collapses a NULL `standard_id`
/// into `None` ("no standard bound") — correct for its own callers and for the
/// #1642 observable, but exactly the distinction this function exists to make.
///
/// # Errors
///
/// #4043 — a `namespace_meta` / standard read fault (incl. a fail-closed
/// decrypt) is an `Err`: pre-#4043 it was `NoPolicy` (allow-on-silence).
fn read_namespace_level(conn: &Connection, namespace: &str) -> Result<NamespaceLevel> {
    use rusqlite::OptionalExtension;
    // `Option<Option<String>>`: outer = row present?, inner = standard bound?
    let row: Option<Option<String>> = conn
        .query_row(SQL_SELECT_NAMESPACE_STANDARD_ID, params![namespace], |r| {
            r.get::<_, Option<String>>(0)
        })
        .optional()
        .context("governance: read namespace_meta level")?;
    let Some(bound) = row else {
        return Ok(NamespaceLevel::NoPolicy); // no row — never configured
    };
    let Some(standard_id) = bound else {
        return Ok(NamespaceLevel::Severed); // row survives, pointer severed
    };
    // `get` keeps the #4043 fail-closed decrypt / read-fault contract and detects
    // a dangling pointer; the metadata is then classified from the RAW column
    // (#4285) because the lenient row mapper defaults an unparseable cell to
    // `{}`, which would read as NoPolicy — fail OPEN.
    if get(conn, &standard_id)
        .context(CTX_READ_NAMESPACE_STANDARD)?
        .is_none()
    {
        // The row names a memory that is not there: a dangling pointer. Same
        // meaning as an explicit severance — governed, policy gone.
        return Ok(NamespaceLevel::Severed);
    }
    Ok(
        match governance_read::classify_bound_standard(conn, namespace, &standard_id)? {
            Some(StandardMetadata::Policy(p, _)) => NamespaceLevel::Policy(p),
            Some(StandardMetadata::NoGovernance) => NamespaceLevel::NoPolicy,
            // #4285 — corrupt metadata (incl. non-object) is `Severed`.
            Some(StandardMetadata::Corrupt(_)) | None => NamespaceLevel::Severed,
        },
    )
}

/// Resolve the governance policy that gates actions in `namespace`.
///
/// v0.6.3.1 (P4, audit G1): walks the inheritance chain leaf-first and
/// returns the most-specific policy. This closes the audit's
/// highest-severity finding — prior to this fix the resolver consulted
/// only the leaf, which left children of governed parents (e.g.
/// `alphaone/secure/team-a` under an `Approve` policy at
/// `alphaone/secure`) **completely ungoverned** despite the
/// architecture page T2 promising "Hierarchical policy inheritance
/// (default at `org/`, overridable at `org/team/`)".
///
/// **Walk semantics** (carefully — easy to get subtly wrong):
///   1. Build the chain via [`build_namespace_chain`] (top-down) and
///      reverse it so we walk leaf → root. The leaf is the namespace
///      we were asked about; the root is the global `*` standard.
///   2. At each level `k`, look up the policy attached to that
///      namespace's standard memory.
///      - If a policy **exists**, it is the most-specific match seen
///        so far. Return it immediately. ("Most specific wins.")
///      - If a policy **also says `inherit: false`**, this is already
///        the same return path — we never reach the parent because
///        we already returned.
///   3. If level `k` has **no policy at all**, keep walking — this is
///      the implicit-inherit branch (no policy means "I don't override
///      my parent").
///   4. If we walk off the top of the chain without finding a policy,
///      return `None` (enforcement remains opt-in for namespaces with
///      no governance configured anywhere in the chain).
///
/// **Where does `inherit: false` actually do work?** When the most-
/// specific policy we hit on the walk has `inherit: false`. That
/// policy is returned (same return point as the inherit=true case),
/// so its rules govern the action; the false flag is what
/// **conceptually stops** the walk above it, but the implementation
/// stops the walk simply by virtue of having found a policy. The flag
/// matters most as a documented contract surfaced to operators: "a
/// policy here authoritatively replaces, not extends, what's above."
/// The flag also flows through the queued-pending-action approver
/// resolution so consensus/agent rules don't accidentally re-walk to
/// a parent.
///
/// Cycle-safety is inherited from `build_namespace_chain`
/// (`MAX_NAMESPACE_DEPTH` bound + visited set, #4477). No new cache is
/// introduced — profile-driven optimization is a v0.7 item.
/// **#2503 — the SEVERED FLOOR.** A level whose `namespace_meta` row EXISTS
/// but whose standard cannot be resolved (severed by a reap, or a legacy
/// dangling pointer) no longer contributes `None`. It is remembered, the walk
/// CONTINUES, and whatever the walk finally resolves is returned with
/// `write`/`promote`/`delete` raised to at least `Owner`
/// ([`GovernancePolicy::with_severed_standard_floor`]); if the walk finds
/// nothing at all, the floor over the default policy is returned instead of
/// `None`.
///
/// Three properties make this the right shape:
///
/// 1. **It can only tighten.** The floor is applied OVER the resolved policy,
///    never INSTEAD of it, so an intact ancestor `write: Approve` survives
///    intact. Short-circuiting on the severed level would have let a severed
///    child silently DOWNGRADE a governed parent — inverting the fix and
///    breaking the inheritance feature `parent_namespace` exists for.
/// 2. **It costs nothing.** Severances are only observed on levels the walk
///    already visits, and the walk still stops at the first policy — so a
///    corpus with no severed rows performs exactly the reads it did before and
///    returns exactly what it did before.
/// 3. **Only levels BELOW the winning policy matter.** If the leaf carries its
///    own policy, an ancestor severance is irrelevant because that ancestor
///    would never have been consulted. Tracking severance only until the first
///    policy is found is therefore precise, not an approximation.
///
/// # Errors
///
/// #4043 — any read fault on the chain walk. Callers MUST refuse on it;
/// mapping it to `None` / the default policy is the fail-open this fixes.
pub fn resolve_governance_policy(
    conn: &Connection,
    namespace: &str,
) -> Result<Option<GovernancePolicy>> {
    // build_namespace_chain returns top-down (`["*", root, ..., leaf]`).
    // Governance resolution wants leaf-first (most specific first), so
    // we reverse before walking.
    //
    // #2542 — the GOVERNANCE chain excludes `-`-inferred parent links so an
    // inferred ancestor (a naming coincidence, possibly a different tenant's
    // namespace) cannot layer its governance/approver policy onto this write.
    let chain = build_namespace_governance_chain(conn, namespace)?;
    let mut severed_level: Option<String> = None;
    for level in chain.into_iter().rev() {
        match read_namespace_level(conn, &level)? {
            // Most-specific match wins. Returning here means an explicit
            // policy at the leaf (or any descendant level with a policy)
            // authoritatively overrides anything above — precisely the
            // inherit=false semantic, applied implicitly. The inherit=false
            // flag is preserved on the returned policy so callers (e.g. the
            // pending_action approver resolver) don't re-walk to a parent.
            NamespaceLevel::Policy(policy) => {
                let policy = *policy;
                return Ok(Some(match severed_level {
                    None => policy,
                    Some(ns) => {
                        warn_severed_floor_applied(&ns, namespace);
                        policy.with_severed_standard_floor()
                    }
                }));
            }
            // #2503 — governed, but the policy is gone. Remember it and keep
            // walking so an intact ancestor policy is still found and honoured.
            NamespaceLevel::Severed => {
                if severed_level.is_none() {
                    severed_level = Some(level);
                }
            }
            // Implicit branch: no policy at this level → keep walking toward
            // the root. This is the "default inherit" behavior that closes G1.
            NamespaceLevel::NoPolicy => {}
        }
    }
    // Walked off the top of the chain. Pre-#2503 this always returned `None`
    // (enforcement stays opt-in for namespaces with no governance configured
    // anywhere in the chain) — still true when nothing was severed. When a
    // level WAS severed, returning `None` is what handed the attacker
    // allow-on-silence over a namespace an operator had deliberately governed;
    // the floor is returned instead.
    Ok(match severed_level {
        None => None,
        Some(ns) => {
            warn_severed_floor_applied(&ns, namespace);
            Some(GovernancePolicy::default().with_severed_standard_floor())
        }
    })
}

/// #2503 — one structured line per resolution that had to fall back to the
/// severed floor, so an operator can tell an intentional policy from a
/// lockout caused by a reaped standard, and knows the one-command remedy.
fn warn_severed_floor_applied(severed_namespace: &str, resolving_for: &str) {
    tracing::warn!(
        target: TRACE_TARGET_STANDARD_SEVERED,
        severed_namespace = %severed_namespace,
        resolving_for = %resolving_for,
        "governance resolution applied the SEVERED FLOOR (write/promote/delete \
         >= owner): the namespace_meta row for the severed namespace survives \
         but its standard memory was reaped, so its policy is unrecoverable. \
         Re-point with `memory_namespace_set_standard`, or clear deliberately \
         with `memory_namespace_clear_standard`."
    );
}

/// v0.7.0 L2-6 — read `governance.skill_promotion_min_depth` from the
/// namespace's most-specific governance metadata blob, leaf-first.
///
/// Mirrors [`resolve_require_approval_above_depth`] (GOD final ruling,
/// leaf-first-wins #2542): an explicit integer decides (overflow saturates to
/// `u32::MAX`); an explicit `null` or a missing standard keeps walking; a
/// well-formed policy that OMITS the key stops the walk; a corrupt or
/// non-integer level keeps walking and, if the walk ends with nothing explicit
/// after passing one, the floor is `u32::MAX` (no promotion). It's a free
/// function (not a [`GovernancePolicy`] field) so it can land without churning
/// every `GovernancePolicy { … }` literal, and it's a per-namespace threshold
/// rather than part of the resolved enforcement policy.
///
/// Returns `None` when no level states a floor (no standard anywhere, or a
/// well-formed policy that omits the key ended the walk) and no corrupt level
/// was passed.
///
/// Returns `Some(threshold)` when a level's key is an unsigned integer.
/// The `memory_skill_promote_from_reflection` MCP tool falls back to the
/// compiled-in default of `1` when this returns `None` — a reflection
/// must have at least one level of synthesised insight (depth ≥ 1)
/// before it can be promoted to a reusable skill.
///
/// # Errors
///
/// #4043 — any read fault on the governance chain walk.
pub fn resolve_skill_promotion_min_depth(
    conn: &Connection,
    namespace: &str,
) -> Result<Option<u32>> {
    // #2542 — governance LAYERING follows only explicitly-declared parents; a
    // `-`-inferred ancestor must not inject a promotion threshold.
    let chain = build_namespace_governance_chain(conn, namespace)?;
    let mut passed_corrupt = false;
    for level in chain.into_iter().rev() {
        let Some(standard_id) = try_get_namespace_standard(conn, &level)? else {
            continue;
        };
        if get(conn, &standard_id)
            .context(CTX_READ_NAMESPACE_STANDARD)?
            .is_none()
        {
            continue;
        }
        // #4285 — classify the RAW column. A corrupt or non-object level is
        // SEVERED: it never contributes a raw key and the walk continues.
        let gov = match governance_read::classify_bound_standard(conn, &level, &standard_id)? {
            Some(StandardMetadata::Policy(_, raw)) => raw,
            Some(StandardMetadata::Corrupt(_)) => {
                passed_corrupt = true;
                continue;
            }
            Some(StandardMetadata::NoGovernance) | None => continue,
        };
        match gov.get("skill_promotion_min_depth") {
            // A well-formed policy that omits the knob: no override here and the
            // walk STOPS (leaf-first-wins, #2542; GOD final ruling), mirroring
            // the approval-depth walk. The result is the passed-corrupt rule.
            None => break,
            // An explicit null keeps walking (the explicit opt-in to inherit).
            Some(serde_json::Value::Null) => {}
            Some(v) => match v.as_u64() {
                // QUAL-3 (FX-5): operator-controlled metadata. Fail-CLOSED on
                // overflow: saturate to `u32::MAX` so NO reflection can be
                // promoted (pinned by
                // `tests/governance_metadata_no_silent_truncation.rs`).
                Some(n) => return Ok(Some(u32::try_from(n).unwrap_or(u32::MAX))),
                // A non-integer value is corrupt: keep walking, fail closed.
                None => passed_corrupt = true,
            },
        }
    }
    // #4285 — a configured level that could not be read as a policy is not
    // silence: with no explicit ancestor value, fail closed (no promotion)
    // until the standard is repaired. An unconfigured chain keeps the default.
    Ok(passed_corrupt.then_some(u32::MAX))
}

/// Return true if `agent_id` matches a registered agent in `_agents`.
///
/// #3182 — this used to end in `.is_ok()`, collapsing EVERY rusqlite failure
/// (dropped table, missing migration, `SQLITE_BUSY`, corruption) into the
/// benign answer "this agent is not registered". That answer is consumed by
/// the governance `Registered` level and by all three pending-action approver
/// gates, and it is INDISTINGUISHABLE from a genuine negative lookup — while
/// the postgres twin (`PostgresStore::is_registered_agent`) propagates. A
/// substrate fault now surfaces as a fault; the callers already sit in
/// `Result` contexts and fail closed on it.
///
/// # Errors
///
/// Any rusqlite failure other than "no matching row".
pub fn is_registered_agent(conn: &Connection, agent_id: &str) -> Result<bool> {
    use rusqlite::OptionalExtension;
    let title = crate::models::agent_registration_title(agent_id);
    let row: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM memories WHERE namespace = ?1 AND title = ?2",
            params![AGENTS_NAMESPACE, &title],
            |r| r.get::<_, i64>(0),
        )
        .optional()?;
    Ok(row.is_some())
}

/// Evaluate a governance level against caller context.
/// - `action`: the [`GovernedAction`] under evaluation; threaded into the
///   [`crate::governance::GovernanceRefusal`] envelope so refusal Display
///   includes the action verb without the caller having to wrap.
/// - `namespace`: target namespace; attached to the refusal envelope.
/// - `memory_owner`: the existing memory's `metadata.agent_id` (delete/promote paths).
///   Pass `None` for store operations.
/// - `namespace_owner`: the `metadata.agent_id` of the namespace's standard memory,
///   used as the "owner" for store operations. Resolved once by the caller.
///
/// #963 Phase 2 — `Deny` returns a typed
/// [`crate::governance::GovernanceRefusal`]. The `reason` field carries
/// the human-readable phrase WITHOUT the `"governance: "` prefix (the
/// envelope's `Display` adds the `"<action> denied by governance: "`
/// header). Pre-#963 the same path produced
/// `Deny(format!("governance: ..."))` which doubled the prefix when
/// consumers re-wrapped via `deny_message`.
///
/// # Errors
///
/// #3182 — propagates a substrate failure from the `Registered`-level
/// registration lookup instead of silently reading it as "not registered".
pub(super) fn evaluate_level(
    conn: &Connection,
    action: GovernedAction,
    namespace: &str,
    level: &GovernanceLevel,
    agent_id: &str,
    memory_owner: Option<&str>,
    namespace_owner: Option<&str>,
) -> Result<GovernanceDecision> {
    use crate::governance::GovernanceRefusal;
    Ok(match level {
        GovernanceLevel::Any => GovernanceDecision::Allow,
        GovernanceLevel::Registered => {
            if is_registered_agent(conn, agent_id)? {
                GovernanceDecision::Allow
            } else {
                GovernanceDecision::Deny(
                    GovernanceRefusal::new(
                        action,
                        GovernanceLevel::Registered,
                        agent_id,
                        format!("caller '{agent_id}' is not a registered agent"),
                    )
                    .with_namespace(namespace),
                )
            }
        }
        GovernanceLevel::Owner => {
            // #3176 — ACTION-KEYED owner selection, aligning with the postgres
            // twin (`PostgresStore::enforce_governance_action`) verbatim.
            //
            // Pre-fix this was `memory_owner.or(namespace_owner)` for EVERY
            // action. `enforce_governance` only resolves `namespace_owner` for
            // `Store`, so for delete/promote/reflect the `.or()` arm was
            // already dead — but on `Store` it made a caller-supplied
            // `memory_owner` WIN over the namespace's standard owner, so a
            // `Store` where `memory_owner == agent != ns_owner` was ALLOWED on
            // sqlite and DENIED on postgres: the same call, the same policy,
            // opposite verdicts. The documented contract on this function is
            // already the postgres mapping ("`namespace_owner` … used as the
            // 'owner' for store operations"; "`memory_owner` … (delete/promote
            // paths). Pass `None` for store operations"), so this restores the
            // documented behaviour AND takes the fail-closed direction.
            // #3638 — a REFLECT is a store-class write INTO the namespace
            // (no memory_id, no memory owner): the namespace standard's
            // owner is the authority, exactly as for `Store`. Pre-#3638 the
            // arm fell to `memory_owner` (always `None` here), so an
            // owner-level standard refused EVERYONE — its own owner included.
            let owner = match action {
                GovernedAction::Store | GovernedAction::Reflect => namespace_owner,
                _ => memory_owner,
            };
            match owner {
                Some(o) if o == agent_id => GovernanceDecision::Allow,
                Some(o) => GovernanceDecision::Deny(
                    GovernanceRefusal::new(
                        action,
                        GovernanceLevel::Owner,
                        agent_id,
                        format!("caller '{agent_id}' is not the owner ('{o}')"),
                    )
                    .with_namespace(namespace)
                    .with_owner(o),
                ),
                None => GovernanceDecision::Deny(
                    GovernanceRefusal::new(
                        action,
                        GovernanceLevel::Owner,
                        agent_id,
                        "owner-level action has no resolvable owner",
                    )
                    .with_namespace(namespace),
                ),
            }
        }
        GovernanceLevel::Approve => {
            // #3292 M6 — sqlite↔pg parity: the namespace-standard owner
            // auto-allows (same as `PostgresStore::enforce_governance_action`).
            // Non-owner still queues a pending_action. Caller translates
            // `Pending` into the queue so the db layer stays the SSOT for
            // pending ids.
            //
            // B15: auto-allow is the NAMESPACE-STANDARD owner on EVERY
            // action, not `memory_owner` for promote/delete. Using the
            // row author skipped the pending queue (ERRORS-09) and
            // broke `promote:approve` / `delete:approve` for the
            // memory's own agent.
            if matches!(namespace_owner, Some(o) if o == agent_id) {
                GovernanceDecision::Allow
            } else {
                GovernanceDecision::Pending(String::new())
            }
        }
    })
}

/// Resolve the namespace-owner (`metadata.agent_id` of the namespace's
/// standard memory) used for `Owner`-level store checks.
///
/// **F1 (v0.7.0 round-2-fixes):** the lookup now walks the inheritance
/// chain leaf-first via [`build_namespace_chain`], returning the
/// `agent_id` of the first standard memory found. This mirrors
/// [`resolve_governance_policy`]'s semantics so that when a deep child
/// inherits a parent's `governance.write = owner` policy, the owner
/// check resolves to the parent's standard owner — matching operator
/// intuition that the helper means "owner of the effective policy at
/// this namespace".
///
/// Without this walk, deep children with no standard of their own
/// triggered `governance: owner-level action has no resolvable owner`
/// despite the parent's policy being correctly inherited.
///
/// #4043 — a read fault is an `Err`, never "no owner" (an Owner gate evaluated
/// against a missing owner must not be reached on evidence nobody read).
pub(crate) fn namespace_owner(conn: &Connection, namespace: &str) -> Result<Option<String>> {
    // build_namespace_chain returns top-down (`["*", root, ..., leaf]`).
    // We want leaf-first so the most-specific owner wins, matching how
    // resolve_governance_policy picks up the most-specific policy.
    //
    // #2542 — resolve the Owner authority over the GOVERNANCE chain so a
    // `-`-inferred ancestor cannot become the effective owner (an Owner-level
    // policy check would otherwise resolve to a foreign tenant's standard owner).
    let chain = build_namespace_governance_chain(conn, namespace)?;
    for level in chain.into_iter().rev() {
        let Some(standard_id) = try_get_namespace_standard(conn, &level)? else {
            continue;
        };
        let Some(mem) = get(conn, &standard_id).context("governance: read namespace owner")? else {
            continue;
        };
        if let Some(owner) = mem
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .map(str::to_string)
        {
            return Ok(Some(owner));
        }
    }
    Ok(None)
}

/// Decide a `Store`/`Delete`/`Promote` whose namespace chain resolves NO
/// governance policy. Extracted from [`enforce_governance`] so the sqlite and
/// postgres gates share one decision shape.
///
/// See [`crate::governance::ENV_REQUIRE_GOVERNED_NAMESPACE`] for why the
/// refusal is OPT-IN rather than the default. `Off` never reaches here (the
/// caller short-circuits it).
pub(super) fn ungoverned_namespace_decision(
    mode: crate::config::PermissionsMode,
    action: GovernedAction,
    namespace: &str,
    agent_id: &str,
) -> GovernanceDecision {
    // Advisory logs rather than blocks by contract; the strict posture is
    // Enforce-only and opt-in. Both legs are byte-identical to the legacy
    // behaviour when the knob is unset.
    if mode == crate::config::PermissionsMode::Advisory
        || !crate::governance::require_governed_namespace()
    {
        return GovernanceDecision::Allow;
    }
    tracing::warn!(
        target: crate::governance::GOVERNANCE_GATE_TRACE_TARGET,
        namespace = %namespace,
        agent_id = %agent_id,
        action = ?action,
        env = crate::governance::ENV_REQUIRE_GOVERNED_NAMESPACE,
        "permissions.mode=enforce + strict admission posture: REFUSING a write into a \
         namespace whose chain resolves no governance policy"
    );
    GovernanceDecision::Deny(crate::governance::ungoverned_namespace_refusal(
        action, agent_id, namespace,
    ))
}

/// Enforce governance for a `GovernedAction`. On [`GovernanceDecision::Pending`],
/// a row is inserted into `pending_actions` and the returned `pending_id` is
/// embedded in the decision.
///
/// v0.7.0 K3 — the gate now consults
/// [`crate::config::active_permissions_mode`] and branches on the
/// active [`crate::config::PermissionsMode`]:
///
/// - [`PermissionsMode::Off`]: skip the gate entirely. Returns `Allow`
///   without touching `resolve_governance_policy` or `pending_actions`.
/// - [`PermissionsMode::Advisory`]: resolve the policy, log any
///   would-be `Deny`/`Pending` outcome at `WARN`, then return `Allow`.
///   No `pending_actions` row is queued. This is the v0.7.0 default —
///   it preserves the v0.6.x posture for upgrading operators where
///   governance metadata was advertised but the wider permission
///   system was honest-disclosed as advisory.
/// - [`PermissionsMode::Enforce`]: the historical strict path.
///   `Deny`/`Pending` decisions surface verbatim and the
///   `pending_actions` row is queued. Audit-ready posture; opt in via
///   `[permissions] mode = "enforce"` in `config.toml`.
///
/// Every consult increments the per-mode counter exposed via
/// [`crate::config::permissions_decision_counts`] so doctor +
/// capabilities can surface gate activity.
///
/// v0.9.0 G10.1 (#1827) — `capability` is the edge-parsed macaroon
/// capability token presented with the request (MCP `capability` param /
/// HTTP `X-AI-Memory-Capability` header / CLI `--capability`), or `None`.
/// In `Enforce` mode a verified in-caveat token flips a base
/// `Deny`/`Pending` to `Allow` via
/// [`crate::governance::capability::apply_at_gate`] — applied INSIDE this
/// gate (rather than at call sites) so no caller can be missed. `None`,
/// `[capabilities].enabled = false`, or any non-Enforce mode is a pure
/// identity: byte-identical legacy decisions and zero new audit bytes.
///
/// [`PermissionsMode`]: crate::config::PermissionsMode
pub fn enforce_governance(
    conn: &Connection,
    action: GovernedAction,
    namespace: &str,
    agent_id: &str,
    memory_id: Option<&str>,
    memory_owner: Option<&str>,
    payload: &serde_json::Value,
    capability: Option<&crate::governance::capability::CapabilityToken>,
) -> Result<GovernanceDecision> {
    use crate::config::{PermissionsMode, active_permissions_mode, record_permissions_decision};

    let mode = active_permissions_mode();
    record_permissions_decision(mode);

    // K3 — `Off` short-circuits before any policy lookup.
    if mode == PermissionsMode::Off {
        return Ok(GovernanceDecision::Allow);
    }

    // FAIL-CLOSED admission (security fix — behaviour change under Enforce).
    //
    // Pre-fix this arm returned `Allow` in EVERY mode: a namespace with no
    // policy anywhere in its chain (a fresh tenant namespace, a typo'd one)
    // skipped the approval / owner / `required_scope` gates entirely — the
    // classic allow-on-silence admission posture, and precisely in the mode
    // whose contract is "govern everything". The #2503 severed floor only
    // covered chains whose standard was REAPED, never the never-configured
    // ones.
    //
    // - `Advisory` is UNCHANGED and silent: it logs rather than blocks by
    //   contract, and warning on every write into an unconfigured namespace
    //   would be a fleet-wide log-volume regression.
    // - `Enforce` REFUSES only when the OPT-IN strict posture
    //   `AI_MEMORY_PERMISSIONS_REQUIRE_GOVERNED_NAMESPACE=1` is engaged. It is
    //   opt-in because "ungoverned subtrees remain opt-in" is a
    //   CUTLINE-PROTECTED ship-gate contract, and because
    //   `AppConfig::effective_permissions_mode` resolves an unconfigured
    //   `[permissions]` block to `enforce` — see
    //   `governance::ENV_REQUIRE_GOVERNED_NAMESPACE` for the full rationale.
    // The refusal returns EARLY, so it never reaches the capability-grant
    // joiner below — see `governance::ungoverned_namespace_refusal` for why.
    //
    // #4043 — an UNREADABLE policy is not an ungoverned one: `Err` under
    // Enforce (callers refuse); Advisory logs and allows by contract.
    let resolved = match resolve_governance_policy(conn, namespace) {
        Ok(resolved) => resolved,
        Err(e) => {
            return governance_read::unreadable_policy_decision(
                mode, action, namespace, agent_id, e,
            );
        }
    };
    let Some(policy) = resolved else {
        return Ok(ungoverned_namespace_decision(
            mode, action, namespace, agent_id,
        ));
    };
    // #880 — `write`/`delete`/`promote` live on `policy.core` after
    // the governance decomposition.
    let level = match action {
        GovernedAction::Store => &policy.core.write,
        GovernedAction::Delete => &policy.core.delete,
        GovernedAction::Promote => &policy.core.promote,
        // v0.7.0 L1-8: Reflect is gated by the L1-8 approval mechanism
        // (`require_approval_above_depth`) in the MCP handler rather than
        // the standard `enforce_governance` pipeline. Map to `write`
        // as the conservative fallback so the arm compiles; in practice
        // no current callsite passes `GovernedAction::Reflect` here.
        GovernedAction::Reflect => &policy.core.write,
    };
    // Always resolve the namespace-standard owner: Owner-level Store
    // uses it, and Approve uses it for every action (B15).
    let ns_owner = namespace_owner(conn, namespace)?;

    let mut decision = evaluate_level(
        conn,
        action,
        namespace,
        level,
        agent_id,
        memory_owner,
        ns_owner.as_deref(),
    )?;

    // #1720 C — per-namespace `required_scope` (refuse-only, fail-closed;
    // see `governance::required_scope_refusal`). Only overrides an `Allow`,
    // BEFORE the Advisory/Enforce branch so both modes handle it uniformly.
    if matches!(action, GovernedAction::Store)
        && matches!(decision, GovernanceDecision::Allow)
        && let Some(required) = policy.core.required_scope
        && let Some(refusal) = crate::governance::required_scope_refusal(
            required,
            payload,
            action,
            policy.core.write.clone(),
            agent_id,
            namespace,
        )
    {
        decision = GovernanceDecision::Deny(refusal);
    }

    // K3 — `Advisory` logs the would-be outcome but does not block or
    // queue a pending row. The capabilities surface continues to
    // advertise `permissions.mode = "advisory"` so external integrators
    // see the consistent posture.
    if mode == PermissionsMode::Advisory {
        match &decision {
            GovernanceDecision::Allow => {}
            GovernanceDecision::Deny(refusal) => {
                tracing::warn!(
                    target: crate::governance::GOVERNANCE_GATE_TRACE_TARGET,
                    namespace = %namespace,
                    agent_id = %agent_id,
                    action = ?action,
                    reason = %refusal.reason,
                    denied_level = %refusal.denied_level.as_str(),
                    "permissions.mode=advisory: would-deny suppressed (allowing)"
                );
            }
            GovernanceDecision::Pending(_) => {
                tracing::warn!(
                    target: crate::governance::GOVERNANCE_GATE_TRACE_TARGET,
                    namespace = %namespace,
                    agent_id = %agent_id,
                    action = ?action,
                    "permissions.mode=advisory: would-queue-approval suppressed (allowing)"
                );
            }
        }
        return Ok(GovernanceDecision::Allow);
    }

    // v0.9.0 G10.1 (#1827) — capability-token grant joiner. Purely
    // additive and Enforce-only (Off/Advisory returned above): only a
    // Deny/Pending base can flip, only when `[capabilities].enabled` and a
    // token was presented; every other case is a pure identity with zero
    // new audit bytes. Applied BEFORE the Pending queue below so a granted
    // Pending never lands a stray approval row.
    let decision = crate::governance::capability::apply_at_gate(
        decision, action, namespace, agent_id, capability,
    );

    // K3 — `Enforce`: the historical strict path. `Pending` queues a
    // `pending_actions` row and returns the canonical id.
    if let GovernanceDecision::Pending(_) = decision {
        let pending_id =
            queue_pending_action(conn, action, namespace, memory_id, agent_id, payload)?;
        return Ok(GovernanceDecision::Pending(pending_id));
    }
    Ok(decision)
}
