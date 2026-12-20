// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Identity, visibility, and governance caller context for SAL operations.

/// Identity + visibility + governance context threaded through every
/// mutating operation. Reuses the NHI-hardened `agent_id` from the
/// existing `crate::identity` resolution chain.
#[derive(Debug, Clone)]
pub struct CallerContext {
    /// The calling agent's resolved `agent_id` (same validation as
    /// `crate::identity::resolve_agent_id`).
    pub agent_id: String,
    /// Optional `as_agent` — when set, visibility filtering runs as
    /// if this agent were the caller (Task 1.5 scope semantics).
    pub as_agent: Option<String>,
    /// Optional request correlator for audit trails. Opaque string;
    /// adapters may persist as metadata.
    pub request_id: Option<String>,
    /// #910 (SAL-level enforcement, 2026-05-19) — when true, the
    /// SAL-layer scope=private visibility filter is BYPASSED for this
    /// context. Reserved for operator-/admin-only call paths
    /// (migrate, full export, federation catchup, GC sweeps); MUST
    /// NOT be set by any tenant-facing handler. Default `false` — the
    /// safe-by-default posture per the CLAUDE.md NHI contract.
    pub bypass_visibility: bool,
    /// v0.9.0 G10.1 (#1827) — an optional macaroon capability token,
    /// parsed ONCE at the transport edge (MCP `capability` param /
    /// HTTP `X-AI-Memory-Capability` header / CLI `--capability`) and
    /// threaded to the governance gates, where a verified in-caveat
    /// token can flip a base `Deny`/`Pending` to `Allow`. Default
    /// `None` — byte-identical legacy behaviour.
    ///
    /// **Identity binding (the pinned `Agent(a)` caveat semantics):**
    /// the token's `Agent` caveat binds against the SAME principal
    /// string the coarse gate evaluates — i.e. whatever `agent_id`
    /// the gate call passes to `enforce_governance`/
    /// `enforce_governance_action`, NOT [`Self::effective_principal`]'s
    /// `as_agent` override. The joiner runs INSIDE the gates on the
    /// gate's own `agent_id` argument, so the binding cannot diverge
    /// from what the ACL authorised (closes the impersonation seam).
    pub capability: Option<crate::governance::capability::CapabilityToken>,
    /// #8443 (arXiv 2610.38209) - trusted-import flag. The SAL store strips a
    /// caller-supplied `content_principal` at ingress; when this flag is set the
    /// strip keeps the value already on the row. Set ONLY by the HTTP import
    /// handler AFTER `role_grounding::restamp_untrusted_import` has re-derived
    /// the value server-side. It carries the principal through and nothing else:
    /// it is not a bypass context and does not touch visibility or governance.
    pub keep_server_principal: bool,
}

impl CallerContext {
    /// Construct a caller context from a resolved agent id. Most
    /// callers use this directly; the richer builders are for tests.
    #[must_use]
    pub fn for_agent(agent_id: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            as_agent: None,
            request_id: None,
            bypass_visibility: false,
            capability: None,
            keep_server_principal: false,
        }
    }

    /// Construct an operator-/admin-only context that BYPASSES the
    /// SAL-level scope=private visibility filter. Reserved for
    /// migrate, full export, federation catchup, GC sweeps —
    /// operator surfaces that must round-trip every row regardless
    /// of `metadata.scope`. Never call this from a tenant-facing
    /// handler.
    ///
    /// v0.7.0 #1062 (Agent-2 #9) — `for_admin_checked` (below) is
    /// the preferred constructor for handler-side use because it
    /// requires the caller to thread the `is_admin` bool from the
    /// handler's admin gate, surfacing the dependency in the type
    /// signature instead of relying on the CodeGraph allowlist
    /// precheck (which can't match a dynamic `caller.clone()`
    /// argument). The literal-arg form is still used by
    /// background paths (federation catchup, GC sweeps) where the
    /// admin posture is structural, not request-gated.
    #[must_use]
    pub fn for_admin(agent_id: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            as_agent: None,
            request_id: None,
            bypass_visibility: true,
            capability: None,
            keep_server_principal: false,
        }
    }

    /// #8443 - mark this context as a trusted import whose `content_principal`
    /// was server-stamped by `restamp_untrusted_import`; the SAL ingress strip
    /// then keeps it. Only the HTTP import handler calls this.
    #[must_use]
    pub fn with_server_stamped_principal(mut self) -> Self {
        self.keep_server_principal = true;
        self
    }

    /// v0.9.0 G10.1 (#1827) — attach an edge-parsed capability token to
    /// this context (builder style). `None` is the identity (legacy).
    #[must_use]
    pub fn with_capability(
        mut self,
        capability: Option<crate::governance::capability::CapabilityToken>,
    ) -> Self {
        self.capability = capability;
        self
    }

    /// v1.0.0 #3507 — the calibration audience this context authorises.
    ///
    /// Sited on `CallerContext` (not duplicated per adapter) so the sqlite
    /// and postgres arms of [`crate::store::MemoryStoreCognition::calibrate_confidence_report`]
    /// cannot disagree about who sees what — the #951 one-predicate rule
    /// applied to the gate itself.
    ///
    /// # Errors
    ///
    /// Propagates [`crate::confidence::calibrate::CalibrationAudience::for_caller`]'s
    /// fail-closed refusal when the effective principal is not a usable
    /// identity.
    pub fn calibration_audience(
        &self,
    ) -> Result<crate::confidence::calibrate::CalibrationAudience, String> {
        if self.bypass_visibility {
            return Ok(crate::confidence::calibrate::CalibrationAudience::admin());
        }
        crate::confidence::calibrate::CalibrationAudience::for_caller(self.effective_principal())
    }

    /// v0.7.0 #1062 (Agent-2 #9) — admin-context constructor that
    /// REQUIRES the caller to thread an `is_admin` bool. Returns
    /// the admin-bypass context when `is_admin` is true and a
    /// tenant-scoped agent context when false. Use this from
    /// tenant-facing handlers that may need admin-mode access for
    /// admin-tagged callers — the `is_admin` argument forces the
    /// type-level dependency so a future refactor that moves the
    /// `for_admin` call earlier in the function (or removes the
    /// gate) becomes a compile error rather than a silent
    /// privilege escalation.
    #[must_use]
    pub fn for_admin_checked(agent_id: impl Into<String>, is_admin: bool) -> Self {
        if is_admin {
            Self::for_admin(agent_id)
        } else {
            Self::for_agent(agent_id)
        }
    }

    /// The effective principal used by SAL-layer visibility filtering.
    /// Returns `as_agent` when set (Task 1.5 — operator-impersonates-
    /// agent), else `agent_id`. See `is_visible_to_caller`.
    #[must_use]
    pub fn effective_principal(&self) -> &str {
        self.as_agent.as_deref().unwrap_or(&self.agent_id)
    }
}
