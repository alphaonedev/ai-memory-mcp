// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Capability gate joiners, audit emission, and transport-edge token parsing.

use super::token::{CapReject, CapRequest, CapabilityToken, verify};
use super::{CapabilityConfig, OpLevel};
use crate::governance::types::{Decision, GOVERNANCE_TRACE_TARGET};

// ---------------------------------------------------------------------------
// apply_capability_grant — the Ask/Pending→Allow joiner (T4)
// ---------------------------------------------------------------------------

/// The audit-relevant outcome of [`apply_capability_grant`]. The joiner is
/// pure — it returns the decision plus what the caller should audit, and does
/// NOT itself perform any I/O, so the hot governance path decides how/where
/// to emit via the existing `append_signed_event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantOutcome {
    /// No capability logic ran (base was Allow, feature off/not-enforce, no
    /// token, or a non-flippable base — a terminal `Deny` (#3111) or a
    /// `Modify`). Emit ZERO new audit bytes.
    NoOp,
    /// A verified grant flipped an `Ask` (pending human-court) base to
    /// `Allow`. Audit a capability-grant event naming the token.
    Granted {
        /// The authorising root id.
        root_id: String,
        /// The issuer id.
        issuer: String,
        /// The effective granted op level.
        op_level: OpLevel,
    },
    /// A presented token failed to verify; the base decision is UNCHANGED.
    /// Audit a capability-reject event.
    Rejected(CapReject),
}

/// Join a verified capability grant onto a base gate [`Decision`].
///
/// Pure identity when: `base == Allow`, capabilities disabled, `mode` is not
/// Enforce, or no token is presented. Otherwise a token that [`verify`]s and
/// covers the request flips ONLY an `Ask` (pending/approve human-court) base
/// to `Allow` (audited grant); a token that fails to verify leaves the base
/// UNCHANGED (audited reject).
///
/// A `Deny` is TERMINAL and is never token-flippable (#3111): it is an
/// explicit operator/rule-derived refusal (a `[permissions]` rule, a
/// `HookDecision::Deny`, an Enforce-mode `Ask` promotion, or a substrate
/// `GovernanceRefusal`), and [`verify`] does not consult those permission
/// rules — so a covering delegated token must not override it. A `Deny` (like
/// `Modify`/`Allow`) is returned untouched as [`GrantOutcome::NoOp`] BEFORE
/// [`verify`] runs, so no path from a `Deny` base can reach `Allow`.
///
/// The `Ask`→`Allow` flip is only reachable when [`verify`] succeeds, which
/// already requires the request op to fit under the issuer ceiling — so a
/// bare `Write` token cannot flip an `Admin`/approve-gated `Ask` and skip a
/// (future G10.3) human court.
#[must_use]
pub fn apply_capability_grant(
    base: Decision,
    cfg: &CapabilityConfig,
    mode_is_enforce: bool,
    token: Option<&CapabilityToken>,
    req: &CapRequest,
) -> (Decision, GrantOutcome) {
    // Identity fast paths — emit no audit.
    if matches!(base, Decision::Allow) || !cfg.enabled || !mode_is_enforce {
        return (base, GrantOutcome::NoOp);
    }
    let Some(tok) = token else {
        return (base, GrantOutcome::NoOp);
    };
    // #3111 — an operator/rule-derived Deny is TERMINAL; only an `Ask`
    // (a pending human court) base is flippable. Every `Deny` that reaches
    // this joiner is an explicit refusal authored by the operator's
    // permission surface — a `[permissions]` rule, a `HookDecision::Deny`,
    // an Enforce-mode promotion of an unwired `Ask`, or a substrate
    // `GovernanceRefusal` shadowed in via `apply_capability_grant_gov`.
    // `verify` checks only the token's version / issuer / HMAC chain /
    // caveats / issuer ceiling — it NEVER consults the permission rules that
    // produced the Deny — so letting a covering token flip a Deny would let a
    // delegated (possibly attenuated, AI-held) token silently bypass a
    // standing operator refusal. Delegation-over-deny is not the trust model
    // on the certified path: a token may satisfy a pending court, never
    // override a Deny. Returning here BEFORE `verify` makes the property
    // STRUCTURAL — no code path from a `Deny` (or `Modify`) base can reach
    // `Decision::Allow`.
    if !matches!(base, Decision::Ask(_)) {
        return (base, GrantOutcome::NoOp);
    }
    match verify(tok, cfg, req) {
        Ok(grant) => (
            Decision::Allow,
            GrantOutcome::Granted {
                root_id: grant.root_id,
                issuer: grant.issuer,
                op_level: grant.op_level,
            },
        ),
        Err(reject) => (base, GrantOutcome::Rejected(reject)),
    }
}

// ---------------------------------------------------------------------------
// G10.1-WIRING (T5–T8) — the impure gate/edge layer around the pure core.
//
// Everything above this line is pure (no clock, no I/O, no globals) and is
// shared verbatim by both backends. The helpers below are the ONLY impure
// surface: they read the process-wide `CapabilityConfig`
// (`crate::config::active_capability_config`), the wall clock, and emit
// forensic audit rows via `crate::governance::audit::record_decision`.
// Both backend gates call [`apply_at_gate`]; every transport edge calls
// [`parse_presented_token`] — one wiring shape, parity by construction.
// ---------------------------------------------------------------------------

/// HTTP request header carrying the wire-form token (`cap1:…`).
/// Lowercase — axum normalises inbound header names to lowercase.
pub const HTTP_CAPABILITY_HEADER: &str = "x-ai-memory-capability";

/// Forensic-audit `kind` for a capability grant (Deny/Pending flipped to
/// Allow by a verified token).
pub const AUDIT_KIND_GRANT: &str = "capability-grant";

/// Forensic-audit `kind` for a capability reject (presented token conferred
/// nothing; base decision unchanged).
pub const AUDIT_KIND_REJECT: &str = "capability-reject";

/// The canonical [`CapRequest::action`] name for a gate-level
/// [`crate::models::GovernedAction`]. SSOT for the gate wiring on BOTH
/// backends so the [`op_level_of`] mapping (which matches these exact
/// spellings and fails closed HIGH on anything else) can never drift from
/// what the gates feed it. NOTE: this is deliberately NOT
/// `GovernedAction::as_str()` (lowercase, the `pending_actions` column
/// vocabulary) — feeding that spelling to `op_level_of` would fail-closed
/// every action to `Admin` and silently dead-end the feature.
#[must_use]
pub fn governed_action_name(action: crate::models::GovernedAction) -> &'static str {
    match action {
        crate::models::GovernedAction::Store => "Store",
        crate::models::GovernedAction::Delete => "Delete",
        crate::models::GovernedAction::Promote => "Promote",
        crate::models::GovernedAction::Reflect => "Reflect",
    }
}

/// Join a capability grant onto the gate-level
/// [`crate::models::GovernanceDecision`]. Delegates the decision algebra to
/// the pure [`apply_capability_grant`] (mapping `Deny(refusal)`→`Deny`
/// (terminal, #3111) and `Pending(id)`→`Ask` (the only flippable base) for
/// the flippability check) and — critically —
/// returns the ORIGINAL `base` value untouched on every non-granted
/// outcome, so a reject is byte-identical to the legacy decision including
/// the typed refusal envelope.
#[must_use]
pub fn apply_capability_grant_gov(
    base: crate::models::GovernanceDecision,
    cfg: &CapabilityConfig,
    mode_is_enforce: bool,
    token: Option<&CapabilityToken>,
    req: &CapRequest,
) -> (crate::models::GovernanceDecision, GrantOutcome) {
    use crate::models::GovernanceDecision;
    // Shadow the gate decision into the pure joiner's `Decision` shape.
    // Only the VARIANT drives the joiner; the payload strings are never
    // read back (the original `base` is returned on non-grant).
    let shadow = match &base {
        GovernanceDecision::Allow => Decision::Allow,
        GovernanceDecision::Deny(refusal) => Decision::Deny(refusal.reason.clone()),
        GovernanceDecision::Pending(id) => Decision::Ask(id.clone()),
    };
    let (_, outcome) = apply_capability_grant(shadow, cfg, mode_is_enforce, token, req);
    if matches!(outcome, GrantOutcome::Granted { .. }) {
        (GovernanceDecision::Allow, outcome)
    } else {
        (base, outcome)
    }
}

/// Emit the forensic-audit row for a [`GrantOutcome`]. [`GrantOutcome::NoOp`]
/// emits NOTHING (zero new audit bytes on the identity paths — the
/// byte-identical-legacy contract). Fire-and-forget via the existing
/// [`crate::governance::audit::record_decision`] sink (a no-op when the
/// forensic sink is not initialised), so this works identically behind the
/// sqlite and postgres gates.
pub fn audit_grant_outcome(req: &CapRequest, base_kind: &'static str, outcome: &GrantOutcome) {
    match outcome {
        GrantOutcome::NoOp => {}
        GrantOutcome::Granted {
            root_id,
            issuer,
            op_level,
        } => {
            crate::governance::audit::record_decision(
                &req.agent_id,
                "allow",
                AUDIT_KIND_GRANT,
                root_id,
                crate::governance::audit::ForensicPayload::new()
                    .ident("issuer", issuer)
                    .label("op_level", op_level.as_str())
                    .ident_or_commit("namespace", &req.namespace)
                    .ident("action", &req.action)
                    .label("flipped_from", base_kind),
            );
        }
        GrantOutcome::Rejected(rej) => {
            crate::governance::audit::record_decision(
                &req.agent_id,
                base_kind,
                AUDIT_KIND_REJECT,
                rej.code(),
                crate::governance::audit::ForensicPayload::new()
                    .ident_or_commit("namespace", &req.namespace)
                    .ident("action", &req.action)
                    .commit("reason", &rej.to_string()),
            );
        }
    }
}

/// The single gate-side wiring hook (T7). Called by BOTH backend gates —
/// `db::enforce_governance` (sqlite + every handler/MCP/CLI path through it)
/// and the postgres inline gate (`PostgresStore::enforce_governance_action`)
/// — in their **Enforce** arm, on the final coarse decision BEFORE the
/// `Pending` row is queued (a granted `Pending` therefore never lands a
/// stray approval row).
///
/// Identity fast paths (zero work, zero audit bytes): no token presented,
/// base already `Allow`, or `[capabilities].enabled = false`.
///
/// The `Pending`→`Allow` flip is explicit and audited (`flipped_from:
/// "pending"` on the grant row) and is only reachable when [`verify`]
/// succeeded — which requires the request op to fit under the issuer
/// ceiling, so a bare `Write` token cannot flip an approve-gated `Admin`
/// op past a (future G10.3) human court.
///
/// **Impersonation seam (pinned, T6):** `agent_id` here MUST be the same
/// principal string the coarse gate itself evaluated (`evaluate_level`'s
/// `agent_id`). [`Caveat::Agent`] binds against exactly that identity — by
/// construction, since this hook runs INSIDE the gates on the very same
/// argument, a token scoped to agent A can never authorise a request the
/// coarse gate evaluated as agent B.
#[must_use]
pub fn apply_at_gate(
    base: crate::models::GovernanceDecision,
    action: crate::models::GovernedAction,
    namespace: &str,
    agent_id: &str,
    token: Option<&CapabilityToken>,
) -> crate::models::GovernanceDecision {
    use crate::models::GovernanceDecision;
    if token.is_none() || matches!(base, GovernanceDecision::Allow) {
        return base;
    }
    let cfg = crate::config::active_capability_config();
    if !cfg.enabled {
        return base;
    }
    let base_kind = match &base {
        GovernanceDecision::Pending(_) => "pending",
        _ => "deny",
    };
    let req = CapRequest {
        action: governed_action_name(action).to_string(),
        namespace: namespace.to_string(),
        agent_id: agent_id.to_string(),
        now: chrono::Utc::now().timestamp(),
    };
    // mode_is_enforce = true by construction: both gates call this hook
    // only from their Enforce arm (Off short-circuits, Advisory returns
    // Allow before reaching it).
    let (decision, outcome) = apply_capability_grant_gov(base, &cfg, true, token, &req);
    audit_grant_outcome(&req, base_kind, &outcome);
    decision
}

/// Actionable operator guidance appended to every edge-parse refusal, so a
/// 403 names the two remedies rather than only the failure code. One const
/// (pm-v3.1 no-scattered-literals discipline) — the message is rendered at
/// every surface (HTTP / MCP / CLI) through [`edge_reject_message`].
pub const EDGE_REJECT_REMEDY: &str = "present a valid, unexpired capability token minted by an \
     allowlisted issuer, or omit the credential entirely to be evaluated on the bare ACL";

/// Render the operator-facing refusal text for a capability credential that
/// was PRESENTED at a transport edge but could not be parsed/decoded.
///
/// Used by every edge call site of [`parse_presented_token`] so the wire
/// message is byte-identical across HTTP, MCP and CLI.
#[must_use]
pub fn edge_reject_message(rej: &CapReject) -> String {
    format!("capability rejected at the edge ({rej}); {EDGE_REJECT_REMEDY}")
}

/// Parse an optionally presented wire token at a transport edge (MCP
/// `capability` param / HTTP `X-AI-Memory-Capability` header / CLI
/// `--capability`). Additive posture (T8):
///
/// - absent/blank ⇒ `Ok(None)` (zero work);
/// - `[capabilities].enabled = false` ⇒ `Ok(None)` WITHOUT parsing — a
///   presented-but-malformed token emits ZERO new audit bytes while the
///   feature is off;
/// - parse failure ⇒ `Err(CapReject)` + a WARN trace + a `capability-reject`
///   forensic row.
///
/// # FAIL-CLOSED (behaviour change, security fix)
///
/// Pre-fix this returned `Option` and collapsed a parse failure into `None`
/// — a request that PRESENTED an unusable bearer credential proceeded
/// anonymously on the bare ACL, byte-indistinguishable from a request that
/// presented nothing. That erased the illegal state "credential presented
/// but unverifiable" instead of representing it (ERRORS-09) and made a
/// security gate recoverable-failure-into-success (ERRORS-01/ERRORS-06).
/// A presented-but-unusable credential is now a typed rejection every
/// caller must handle (`#[must_use]` on `Result`), surfaced as
/// `403 GOVERNANCE_REFUSED`.
///
/// The absent-credential path is UNCHANGED: omitting the header/param/flag
/// still yields `Ok(None)` and the bare ACL decides. Only a caller that
/// actively presents an unusable credential is refused.
///
/// # Errors
///
/// Returns the typed [`CapReject`] when a non-blank credential was
/// presented while `[capabilities].enabled` and it failed
/// [`CapabilityToken::from_wire`].
pub fn parse_presented_token(
    raw: Option<&str>,
    actor: &str,
) -> std::result::Result<Option<CapabilityToken>, CapReject> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !crate::config::active_capability_config().enabled {
        return Ok(None);
    }
    match CapabilityToken::from_wire(raw) {
        Ok(tok) => Ok(Some(tok)),
        Err(rej) => {
            tracing::warn!(
                target: GOVERNANCE_TRACE_TARGET,
                actor = %actor,
                code = rej.code(),
                "capability token failed to parse at the edge; \
                 REFUSING the request (fail-closed: a presented-but-unusable \
                 credential is never downgraded to anonymous)"
            );
            crate::governance::audit::record_decision(
                actor,
                "deny",
                AUDIT_KIND_REJECT,
                rej.code(),
                crate::governance::audit::ForensicPayload::new().label("stage", "edge-parse"),
            );
            Err(rej)
        }
    }
}
