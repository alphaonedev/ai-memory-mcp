// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Inbound namespace-scope confinement for federated write, by-id, and
//! governance (`namespace_meta`) lanes (#2447, #2479, #2488, #2536, #3582).

use super::lanes::{
    ALLOW_ALL_NAMESPACE_PATTERN, GLOBAL_STANDARD_NAMESPACE, NAMESPACE_META_DESCENDANT_PROBE_SUFFIX,
    lane_is_destructive,
};

/// Whether the operator has DECLARED a non-empty `allowed_namespaces` scope
/// for this peer — the predicate that selects Layer 1 over Layer 2 below.
///
/// An enrolled peer whose scope row omits `allowed_namespaces` is a legal
/// shape: `PeerScope::allowed_namespaces` is `#[serde(default)]`, so an
/// operator who enrolls a peer purely to configure `allowed_sender_agent_ids`
/// (the #238 attestation) silently gets `[]`. That peer has declared no scope
/// to match against, so Layer 1 has nothing to enforce and Layer 2 decides.
#[must_use]
pub fn peer_declares_namespace_scope(
    peer_id: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
) -> bool {
    peer_id
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .and_then(|p| attest_cfg.scope_for(p))
        .is_some_and(|scope| !scope.allowed_namespaces.is_empty())
}

/// Whether this push presents a peer id that is ENROLLED in a non-empty
/// `AI_MEMORY_FED_PEER_ATTESTATION` allowlist — regardless of whether that
/// peer's row declares any `allowed_namespaces`.
///
/// The sibling of [`peer_declares_namespace_scope`], and the predicate that
/// separates the ONE peer shape [`require_push_namespace_scope_enabled`]
/// governs WITHIN a configured allowlist from the two it must NEVER govern.
/// The absent-allowlist decision is separate (#3582).
///
/// # Why this exists (the #2497 regression it closes)
///
/// Under an enrolled posture, THREE distinct peer shapes fall through to
/// Layer 2 — and only ONE of them is the shape the knob was written for:
///
/// | shape | `scope_for(peer)` | governed by knob 147? |
/// |---|---|---|
/// | enrolled, `allowed_namespaces: []` | `Some(empty)` | **YES** — the #2447 Layer-2 shape |
/// | peer id ABSENT (or whitespace-only) | n/a | **NO** — refuse unconditionally |
/// | peer NOT in a non-empty allowlist | `None` | **NO** — refuse unconditionally |
///
/// The first #2488 fix routed all three through the knob, so
/// `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0` — a documented rollout
/// hatch — granted an ANONYMOUS or UNKNOWN peer unbounded delete-by-id on a
/// node that had declared an allowlist. That both regressed the parent's
/// behaviour for those shapes (`namespace_allowed` refused them via
/// `sync_trust_peer_bypass()`'s default-false) and falsified this module's own
/// documented claim that the knob's blast radius is ONE config shape. A
/// malformed header makes it worse: `extract_peer_id` drops a whitespace-only
/// `X-Peer-Id` to `None`, and the #1056 TOFU enrollment guard is
/// `if let Some(peer_id)`, so "malformed" and "absent" are indistinguishable
/// to that gate and neither is caught there.
///
/// An operator who genuinely wants an unlisted peer admitted removes the
/// allowlist AND explicitly opts out of the scope requirement in Standard
/// posture, or enrolls the peer. A configured allowlist always remains binding.
#[must_use]
pub fn peer_enrolled_in_allowlist(
    peer_id: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
) -> bool {
    peer_id
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .and_then(|p| attest_cfg.scope_for(p))
        .is_some()
}

/// Whether the write-lane gate needs the EXISTING local row's namespace
/// resolved before [`inbound_write_namespace_authorized`] can decide.
///
/// `false` short-circuits a per-memory `get`-by-id on the federation hot path:
/// when Layer 1 is not armed for this peer the stored namespace cannot change
/// the verdict (Layer 2 refuses — or accepts — on the peer's scope alone).
/// Zero-config deployments therefore pay ZERO extra reads.
///
/// # This is an ELISION predicate, never a GATE predicate (#2488)
///
/// It answers "may I skip the probe?", NOT "must I check this peer?". Wrapping
/// a whole gate in it — as the postgres delete lane did between #2447 and
/// #2488 — makes the gate UNREACHABLE for exactly the peer shapes Layer 2 was
/// written to refuse (enrolled-unscoped, header-absent), because those are the
/// shapes for which it returns `false`. The correct structure is
/// to call [`inbound_namespace_gate_enabled`] before the verdict; this predicate
/// only elides the read whose answer cannot change the verdict.
#[must_use]
pub fn inbound_write_needs_existing_namespace(
    peer_id: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
) -> bool {
    attest_cfg.has_allowlist() && peer_declares_namespace_scope(peer_id, attest_cfg)
}

/// #2479 Amendment E — whether the operator DECLARED an unconditional allow-all
/// scope for this peer.
///
/// # Why this is not `namespace_allowed(peer, "*", cfg)`
///
/// `glob_match` treats a bare `*` as "any SINGLE-segment target" (#1902), and
/// the literal string `"*"` contains no `/` — so `glob_match("*", "*")` is
/// `true`. An operator who writes `allowed_namespaces: ["*"]`, documented as
/// "any top-level namespace", would therefore also be granting the GLOBAL
/// standard, whose reach is every DEEP namespace the peer explicitly may NOT
/// write. That is precisely the whole-tree widening #1902 closed inside
/// `glob_match`, re-opened by a different door. So Amendment E asks a different
/// question — "did the operator declare `**`?" — and answers it by literal
/// comparison, with no glob semantics involved.
#[must_use]
pub fn peer_scope_is_allow_all(
    peer_id: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
) -> bool {
    peer_id
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .and_then(|p| attest_cfg.scope_for(p))
        .is_some_and(|scope| {
            scope
                .allowed_namespaces
                .iter()
                .any(|p| p == ALLOW_ALL_NAMESPACE_PATTERN)
        })
}

/// Whether a namespace mutation must reach the shared authorization helpers.
/// The read-elision predicate remains separate: no allowlist needs no row probe,
/// but still requires a refusal when namespace scope is required (#3582).
#[must_use]
pub fn inbound_namespace_gate_enabled(
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
    require_push_namespace_scope: bool,
) -> bool {
    attest_cfg.has_allowlist() || require_push_namespace_scope
}

/// One absent-allowlist decision for memory, by-id, and governance mutations.
fn unconfigured_namespace_authorized(lane: &str, require_push_namespace_scope: bool) -> bool {
    if !require_push_namespace_scope {
        return true;
    }
    tracing::warn!(
        target: crate::handlers::federation_receive::ATTESTATION_TRACE_TARGET,
        "sync_push: refusing federated {lane} entry — namespace scope is required \
         but AI_MEMORY_FED_PEER_ATTESTATION has no allowlist (#3582). Configure \
         the peer's allowed_namespaces; legacy replication requires the explicit \
         Standard-posture AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0 opt-out."
    );
    false
}

/// #2447 (CWE-284, security-high) — namespace confinement for an inbound
/// relayed MEMORY write, shared verbatim by the sqlite (`sync_push`) and
/// postgres (`sync_push_via_store`) receive loops so both backends behave
/// identically.
///
/// ## The hole this closes
///
/// The three federation lanes were asymmetric: the PULL lane (`/sync/since`)
/// filters its projection through the peer's `allowed_namespaces`, and the
/// DELETE lane resolves each target row's namespace and refuses out-of-scope
/// ids (#1934) — but the inbound `memories[]` WRITE loop consulted NEITHER.
/// A comment in `federation_receive.rs` asserted the write lane was confined
/// "via `resolve_inbound_attribution`"; that is false. `resolve_inbound_attribution`
/// gates WHO you may claim to be (`metadata.agent_id` against
/// `PeerScope::allowed_sender_agent_ids`), never WHICH namespace you may write
/// into. So a peer attested with `allowed_namespaces: ["public/*"]` could POST
/// a memory whose `namespace` is `secure/ops` and the row was persisted and
/// thereafter served to that tenant's agents as substrate truth.
///
/// ## Both namespaces are checked (the merge-clobber variant)
///
/// Checking only the inbound CLAIMED namespace would leave a trivially
/// equivalent bypass: `merge_memory` resolves the `namespace` field by LWW
/// (`crate::models::crdt_merge`), and `merge_inbound` field-merges ANY inbound
/// row whose `id` matches an existing local row. A `public/*`-scoped peer that
/// pushes `{id: <a known secure/ops row id>, namespace: "public/x", …}` with a
/// fresh `updated_at` would pass a claimed-only check and then RELOCATE the
/// `secure/ops` row into `public/x`, clobbering its title/content — a write
/// into (and destruction of) a namespace the peer was explicitly denied. So
/// when the caller resolved an existing row for this id, its STORED namespace
/// must be in scope too — the same "resolve the target row's namespace" rule
/// the #1934 delete lane applies, unioned with the pull lane's claimed-namespace
/// filter.
///
/// ## Two composed layers (the #1843 shape)
///
/// #3582: no allowlist is a refusal while the default-on namespace-scope
/// requirement is enabled. Legacy replication requires an explicit Standard
/// posture opt-out (`AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0`).
/// A configured-but-broken allowlist still fails closed independently of that
/// opt-out, through the existing enrollment checks below.
///
/// - **Layer 1 (always-on, no knob)** — the peer DECLARED a non-empty
///   `allowed_namespaces` ([`peer_declares_namespace_scope`]). Both the claimed
///   and the stored namespace must glob-match it, through the shared #239
///   primitive `namespace_allowed` — the same function the #1934 delete lane
///   and the `/sync/since` projection filter call, so all three lanes share one
///   glob semantics and there is no second implementation to drift.
/// - **Layer 2 ([`require_push_namespace_scope_enabled`], default ON)** — the
///   peer is enrolled but declared NO namespace scope. Default-deny, matching
///   what that same config already means on the pull lane; the falsy token is
///   the staged-rollout opt-out and `["**"]` is the per-peer one.
///
/// [`resolve_inbound_attribution`]: crate::handlers::federation_receive::resolve_inbound_attribution
/// [`signal_author_authorized`]: crate::handlers::federation_receive::signal_author_authorized
///
/// Returns `true` when the memory may be applied, `false` (with a
/// namespace-naming WARN already emitted under
/// [`crate::handlers::federation_receive::ATTESTATION_TRACE_TARGET`]) when the
/// caller must `skipped += 1; continue` — a PER-MEMORY skip that never aborts
/// the rest of the batch, matching the #1843 signal-lane disposition.
///
/// `existing_namespace` is the stored namespace of the local row with the same
/// `id` (`None` when no such row exists, or when
/// [`inbound_write_needs_existing_namespace`] said the read was unnecessary).
/// A caller whose existence probe FAILED must fail closed (skip the row)
/// rather than pass `None` — `None` here means "provably no local row".
#[must_use]
pub fn inbound_write_namespace_authorized(
    lane: &str,
    memory_id: &str,
    claimed_namespace: &str,
    existing_namespace: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
    peer_id: Option<&str>,
    require_push_namespace_scope: bool,
) -> bool {
    use crate::federation::peer_attestation::namespace_allowed;
    use crate::handlers::federation_receive::ATTESTATION_TRACE_TARGET;

    // #3582: absent authorization config must not bypass the scope requirement.
    if !attest_cfg.has_allowlist() {
        return unconfigured_namespace_authorized(lane, require_push_namespace_scope);
    }

    // Layer 1 — enforce the scope the operator actually declared.
    if peer_declares_namespace_scope(peer_id, attest_cfg) {
        for (namespace, source) in [
            (Some(claimed_namespace), "claimed"),
            (existing_namespace, "stored"),
        ] {
            let Some(namespace) = namespace else { continue };
            if !namespace_allowed(peer_id, namespace, attest_cfg) {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    memory_id = %memory_id,
                    namespace = %namespace,
                    namespace_source = source,
                    peer_id = %peer_id.unwrap_or(""),
                    "sync_push: refusing federated {lane} entry outside the peer's \
                     namespace scope (#2447); skipping this entry, batch survives"
                );
                return false;
            }
        }
        return true;
    }

    // Layer 2 — enrolled peer that declared no namespace scope at all.
    layer2_unscoped_peer_authorized(
        lane,
        memory_id,
        Some(claimed_namespace),
        attest_cfg,
        peer_id,
        require_push_namespace_scope,
    )
}

/// Layer 2 of the inbound namespace gate — the disposition of an ENROLLED peer
/// that declared no `allowed_namespaces` at all. Factored out of
/// [`inbound_write_namespace_authorized`] so every lane (`memories[]`,
/// `archives[]`, `restores[]`, `deletions[]`) refuses through ONE site and the
/// refusal prose cannot fork per lane.
///
/// Returns `true` when the entry may proceed (the documented
/// `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0` rollout window), `false` with
/// the operator-actionable WARN already emitted.
///
/// `namespace` is for the log line only — it is never consulted for the verdict,
/// which is why the caller may legitimately pass `None` after eliding the probe
/// (see [`inbound_write_needs_existing_namespace`]).
///
/// ## Only the ENROLLED-UNSCOPED shape is knob-governed (#2497)
///
/// Three peer shapes reach here under an enrolled posture, and
/// `require_push_namespace_scope` governs exactly ONE of them — see
/// [`peer_enrolled_in_allowlist`] for the table and the regression that
/// conflating them caused. A header-absent or not-in-the-allowlist push is
/// refused UNCONDITIONALLY, so the rollout hatch can never widen into an
/// anonymous-or-unknown-peer grant.
fn layer2_unscoped_peer_authorized(
    lane: &str,
    memory_id: &str,
    namespace: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
    peer_id: Option<&str>,
    require_push_namespace_scope: bool,
) -> bool {
    use crate::handlers::federation_receive::ATTESTATION_TRACE_TARGET;

    // #2497 — the two shapes the knob must NEVER govern. Refuse UNCONDITIONALLY.
    // `peer_id` here is already the post-`extract_peer_id` value, so a
    // whitespace-only header has collapsed to `None` and lands in the same arm.
    if !peer_enrolled_in_allowlist(peer_id, attest_cfg) {
        let shape = if peer_id.map(str::trim).is_none_or(str::is_empty) {
            "no x-peer-id header was presented (or it was empty/whitespace)"
        } else {
            "the presented x-peer-id is not enrolled in AI_MEMORY_FED_PEER_ATTESTATION"
        };
        tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            memory_id = %memory_id,
            namespace = %namespace.unwrap_or(""),
            peer_id = %peer_id.unwrap_or(""),
            "sync_push: refusing federated {lane} entry — this node declares a peer \
             allowlist and {shape}, so the peer has NO namespace scope to act within \
             (#2447/#2497). This refusal is UNCONDITIONAL: \
             AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE governs only an ENROLLED peer \
             that declared no allowed_namespaces, never an anonymous or unenrolled \
             one. Enroll the peer in AI_MEMORY_FED_PEER_ATTESTATION (with a real \
             scope, or [\"**\"] for a deliberate per-peer allow-all). A Standard-posture \
             legacy rollout requires removing the allowlist AND explicitly setting \
             AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0."
        );
        return false;
    }

    if !require_push_namespace_scope {
        return true;
    }
    // #2488 — the refusal prose must not contradict the lane it is refusing.
    // The pre-#2488 text ("its read + delete scope are already empty — refusing
    // this deletions entry") read as "your delete scope is already empty,
    // therefore I refuse your delete", which is circular on this lane and told
    // the operator nothing actionable. It is also no longer factually true of
    // the delete lane: since #2488 the delete disposition is governed by this
    // very knob rather than hard-coded deny-on-empty.
    let scope_note = if lane_is_destructive(lane) {
        "so its read (/sync/since) and write scopes are both empty — a peer that may \
         neither read nor write in ANY namespace may not hard-DELETE in one either"
    } else {
        "so its write scope would be unbounded while its read (/sync/since) scope is \
         already empty"
    };
    tracing::warn!(
        target: ATTESTATION_TRACE_TARGET,
        memory_id = %memory_id,
        namespace = %namespace.unwrap_or(""),
        peer_id = %peer_id.unwrap_or(""),
        "sync_push: peer is enrolled but declares no allowed_namespaces, {scope_note} — \
         refusing this {lane} entry (#2447). Declare the peer's namespace scope in \
         AI_MEMORY_FED_PEER_ATTESTATION (use [\"**\"] for a deliberate allow-all), or \
         set AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0 for a rollout window."
    );
    false
}

/// #2447 — the by-id sibling of [`inbound_write_namespace_authorized`], for the
/// `/sync/push` lanes that act on an EXISTING row rather than a caller-supplied
/// one (`archives[]`, `restores[]`, and since #2488 `deletions[]`): there is no
/// claimed namespace to check, only the row's stored one.
///
/// Kept as a thin wrapper rather than a second policy so the two layers — and
/// therefore the disposition of an enrolled peer that declares no scope — stay
/// IDENTICAL across every lane. Before #2488 the `deletions[]` lane was the
/// exception: sqlite called the deny-on-empty
/// [`crate::federation::peer_attestation::namespace_allowed`] verbatim (refusing
/// EVERY zero-config deletion — a silent delete-replication outage, #2491) while
/// postgres wrapped the whole gate in the read-ELISION predicate
/// [`inbound_write_needs_existing_namespace`] (skipping the gate entirely for the
/// enrolled-unscoped peer Layer 2 exists to refuse, #2488). Both now route here,
/// so all four lanes share one verdict on all four peer shapes.
///
/// ## `stored_namespace: Option<&str>` (#2488)
///
/// `None` means "the caller deliberately did NOT read the stored namespace,
/// because [`inbound_write_needs_existing_namespace`] said its answer cannot
/// change the verdict" — i.e. Layer 1 is not armed for this peer and Layer 2
/// decides on the peer's posture alone. The parameter is typed `Option` rather
/// than taking a `&str` the caller fabricates with `unwrap_or("")` so that
/// "unread on the Layer-2 path" is enforced by the compiler instead of by
/// convention: a caller cannot accidentally feed an empty string into a Layer-1
/// glob match, and this function cannot accidentally consult a namespace that
/// was never resolved.
///
/// A caller whose probe FAILED must fail closed at the call site (skip the item)
/// and must never arrive here as `None`; a caller that PROVED there is no such
/// row must count the no-op and never reach here at all. If `None` arrives while
/// Layer 1 IS armed the verdict is a fail-closed `false` — the stored namespace
/// is load-bearing on that path, so an absent value cannot be waved through.
#[must_use]
pub fn inbound_by_id_namespace_authorized(
    lane: &str,
    memory_id: &str,
    stored_namespace: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
    peer_id: Option<&str>,
    require_push_namespace_scope: bool,
) -> bool {
    // Same absent-allowlist decision as every other namespace mutation lane.
    if !attest_cfg.has_allowlist() {
        return unconfigured_namespace_authorized(lane, require_push_namespace_scope);
    }
    match stored_namespace {
        // Layer 1 is (or may be) armed and the caller resolved the row — the
        // stored namespace is the subject of the scope check on a by-id lane.
        Some(namespace) => inbound_write_namespace_authorized(
            lane,
            memory_id,
            namespace,
            None,
            attest_cfg,
            peer_id,
            require_push_namespace_scope,
        ),
        None if peer_declares_namespace_scope(peer_id, attest_cfg) => {
            tracing::warn!(
                target: crate::handlers::federation_receive::ATTESTATION_TRACE_TARGET,
                memory_id = %memory_id,
                peer_id = %peer_id.unwrap_or(""),
                "sync_push: refusing federated {lane} entry — Layer 1 is armed for this \
                 peer, so the target row's stored namespace is load-bearing, but the \
                 caller elided the probe (#2488 fail-closed)"
            );
            false
        }
        // Layer-2-only shape: the stored namespace was never read because it
        // cannot change the verdict.
        None => layer2_unscoped_peer_authorized(
            lane,
            memory_id,
            None,
            attest_cfg,
            peer_id,
            require_push_namespace_scope,
        ),
    }
}

/// #2479 (CWE-284) — namespace confinement for the `/sync/push` GOVERNANCE-
/// STANDARD lanes (`namespace_meta[]` + `namespace_meta_clears[]`), routed
/// through the SAME shared Layer-1/Layer-2 verdict every other confined lane
/// uses so this lane's disposition of all four peer shapes is byte-identical to
/// theirs and the empty-scope case honours
/// `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` rather than hard-coding one.
///
/// ## The hole this closes
///
/// The two loops validated `validate_namespace` / `validate_id` and nothing
/// else, then called `db::set_namespace_standard` / `db::clear_namespace_standard`
/// directly. Neither consulted the peer's `allowed_namespaces`. That is an
/// authz-CONFIG takeover rather than a data write: the row selects the standard
/// memory whose `metadata.governance` `resolve_governance_policy` returns, so it
/// rewrites the rules every subsequent LOCAL write to that namespace is judged
/// against — approval level, approver identity, delete gating — and the clear
/// lane is the same reach in the destructive direction.
///
/// ## Which namespaces this gates, and which it provably cannot
///
/// The apply-path touches, and this function gates, the UNION of:
///
/// - **`namespace`** — the `namespace_meta` row written or deleted. It is the
///   table's PRIMARY KEY, so unlike `memories[]` there is no id under which a
///   row could be RELOCATED: declared and stored are the same string and the
///   #2447 merge-clobber probe has no subject here. That is why this lane needs
///   no by-id probe at all and this function is backend-blind.
/// - **`declared_parent`** — spliced into that namespace's inheritance chain, so
///   it changes which OTHER namespace's policy governs by reference rather than
///   by value. Gated per the issue's own acceptance criterion ("a peer must not
///   attach a namespace it owns as the parent of one it does not, nor vice
///   versa"). Two honest caveats: (a) `build_namespace_chain` consults the
///   explicit parent only on the ROOT `/` segment of a queried namespace, so a
///   parent stored on `a/b` is inert for `a/b`'s own chain and this gate is
///   behaviour-relevant only for single-segment namespaces; (b) a parent of
///   literal `*` is likewise inert (the chain walk skips it) yet is still gated
///   here for uniformity — an operator hitting that refusal should drop the
///   redundant field, since the global standard is already in every chain.
///
/// It also gates (Amendment #2536):
///
/// - **the DESCENDANTS of `namespace` by inheritance.** `resolve_governance_policy`
///   walks leaf-first and returns the first level carrying a policy, so a peer
///   scoped to an ANCESTOR (e.g. exactly `["secure"]`) would otherwise set the
///   DEFAULT policy of every `secure/**` namespace that carries none of its own.
///   Full pattern-vs-pattern subsumption is not in the #239 `glob_match` SSOT;
///   instead we require the peer to also be authorized for a **concrete deep
///   descendant probe** of `namespace` (same `inbound_write_namespace_authorized`
///   path). Exact-scope and single-level `prefix/*` peers fail that probe;
///   `prefix/**` and `**` succeed. See #2536.
/// - **Not gated: the namespace the `standard_id` memory LIVES IN.**
///   `set_namespace_standard` deliberately permits cross-namespace binding
///   ("shared policy"), so gating it would break a documented feature; the
///   read-amplification that binding a foreign memory enables is tracked
///   separately.
///
/// ## Amendment E — the global standard is not just another namespace
///
/// A row on [`GLOBAL_STANDARD_NAMESPACE`] is the substrate-wide default policy,
/// so it is refused UNLESS the operator declared an unconditional allow-all
/// scope ([`peer_scope_is_allow_all`]). That check runs BEFORE the layered
/// verdict and is therefore NOT governed by
/// `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE`: the knob is a per-peer rollout
/// hatch for one config shape, and a hatch that hands a peer the governance
/// default of every namespace on the node is not that. See
/// [`peer_scope_is_allow_all`] for why `glob_match("*", "*") == true` makes the
/// naive check unsafe.
///
/// ## Zero-config
///
/// Without an allowlist, the default-on scope requirement refuses mutation.
/// Only the explicit Standard-posture opt-out preserves legacy replication.
/// Callers must run this gate when either an allowlist exists OR the scope
/// requirement is enabled, using [`inbound_namespace_gate_enabled`].
///
/// [`PeerAttestationConfig::has_allowlist`]: crate::federation::peer_attestation::PeerAttestationConfig::has_allowlist
///
/// Returns `true` when the entry may proceed; `false` with an
/// operator-actionable WARN already emitted, in which case the caller must count
/// the refusal and `continue`.
#[must_use]
pub fn inbound_namespace_meta_authorized(
    lane: &str,
    namespace: &str,
    declared_parent: Option<&str>,
    attest_cfg: &crate::federation::peer_attestation::PeerAttestationConfig,
    peer_id: Option<&str>,
    require_push_namespace_scope: bool,
) -> bool {
    use crate::handlers::federation_receive::ATTESTATION_TRACE_TARGET;

    // Same absent-allowlist decision, including the global standard.
    if !attest_cfg.has_allowlist() {
        return unconfigured_namespace_authorized(lane, require_push_namespace_scope);
    }

    // Amendment E — before, and independent of, the layered verdict.
    if namespace == GLOBAL_STANDARD_NAMESPACE && !peer_scope_is_allow_all(peer_id, attest_cfg) {
        tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            namespace = %namespace,
            peer_id = %peer_id.unwrap_or(""),
            "sync_push: refusing federated {lane} entry on the GLOBAL standard '*' — that row \
             is not one namespace's policy, it is the substrate-wide default that \
             build_namespace_chain prepends to EVERY namespace's inheritance chain, including \
             deep namespaces this peer may not write (#2479 Amendment E). This refusal is \
             UNCONDITIONAL: AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE does not govern it. \
             Note a bare \"*\" in allowed_namespaces means ONE top-level segment (#1902), not \
             allow-all — declare \"**\" for this peer if it is genuinely trusted to set the \
             substrate-wide governance default."
        );
        return false;
    }

    // The row's own namespace, then the parent it splices above that namespace.
    // `namespace` is the table PRIMARY KEY, so there is no stored-vs-claimed
    // split to resolve and no probe to elide — both subjects are on the wire.
    for candidate in [Some(namespace), declared_parent] {
        let Some(candidate) = candidate else { continue };
        if !inbound_write_namespace_authorized(
            lane,
            namespace,
            candidate,
            None,
            attest_cfg,
            peer_id,
            require_push_namespace_scope,
        ) {
            return false;
        }
    }

    // #2536 — inheritance reaches descendants. After authorizing `namespace`
    // itself, require authorization for a concrete deep descendant so an
    // exact-scope peer cannot set (or clear) a standard that becomes the
    // default policy of out-of-scope children. Amendment E already gates the
    // global `*` row; skip the probe there (and there is no meaningful child
    // of `*`).
    if namespace != GLOBAL_STANDARD_NAMESPACE {
        let descendant_probe = format!("{namespace}{NAMESPACE_META_DESCENDANT_PROBE_SUFFIX}");
        if !inbound_write_namespace_authorized(
            lane,
            namespace,
            &descendant_probe,
            None,
            attest_cfg,
            peer_id,
            require_push_namespace_scope,
        ) {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                namespace = %namespace,
                descendant_probe = %descendant_probe,
                peer_id = %peer_id.unwrap_or(""),
                "sync_push: refusing federated {lane} entry — peer scope covers \
                 this namespace but not its descendants (#2536); a governance standard \
                 (or clear) on an ancestor is the default policy of every child \
                 without its own. Declare a tree pattern (namespace/** or **) for \
                 this peer if it is trusted to set hierarchical governance."
            );
            return false;
        }
    }

    true
}
