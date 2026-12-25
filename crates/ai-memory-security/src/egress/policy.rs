// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Inference-plane egress taxonomy, posture parsing, and decision types.

/// Env var selecting the inference-plane egress posture.
pub const ENV_INFERENCE_EGRESS: &str = "AI_MEMORY_INFERENCE_EGRESS";
/// Canonical wire token for [`InferenceEgressMode::LoopbackOnly`].
pub const MODE_LOOPBACK_ONLY: &str = "loopback-only";

/// D14 egress-class taxonomy — the lanes through which the substrate can
/// ship bytes off-host. #1963 newly gates the two inference variants; the
/// other three name the pre-existing egress lanes (each already carries
/// its own guard — SSRF, peer-enrollment, secret-screen) so the taxonomy
/// is complete for audit / documentation purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressClass {
    /// HMAC-signed webhook dispatch (`src/subscriptions.rs`; SSRF-guarded).
    Webhook,
    /// Peer `/sync/push` federation fanout (`src/federation`).
    Federation,
    /// Forensic-bundle export egress (`src/forensic`; secret-screened).
    ForensicExport,
    /// Outbound chat / LLM completion POST (#1963).
    InferenceLlm,
    /// Outbound embedding POST to an embedding vendor (#1963).
    InferenceEmbedding,
}

impl EgressClass {
    /// The canonical wire / audit token for this class.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Federation => "federation",
            Self::ForensicExport => "forensic_export",
            Self::InferenceLlm => "inference_llm",
            Self::InferenceEmbedding => "inference_embedding",
        }
    }

    /// Whether this class is an inference-plane lane (the two the #1963
    /// gate governs).
    #[must_use]
    pub fn is_inference(self) -> bool {
        matches!(self, Self::InferenceLlm | Self::InferenceEmbedding)
    }
}

/// How the substrate treats outbound inference-plane egress. Resolved from
/// [`ENV_INFERENCE_EGRESS`]; the compiled default is [`Self::Allow`]
/// (byte-identical legacy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InferenceEgressMode {
    /// Any resolved inference target is permitted (legacy default).
    #[default]
    Allow,
    /// Only loopback / localhost inference targets are permitted; an
    /// external-vendor target is refused.
    LoopbackOnly,
    /// Every inference-plane egress is refused (air-gapped posture).
    Deny,
    /// #3822 (5-agent vote 4d3ea1c5, option A) — every resolved address of the
    /// target must be an INTERNAL address (loopback / RFC1918 / RFC4193 ULA /
    /// RFC6598 CGNAT), none link-local/multicast/broadcast/unspecified, and
    /// none a known cloud-metadata literal — after `normalize_ip`. Requires
    /// DNS resolution (resolve-then-pin); a DNS-rebind or any public address in
    /// the set is refused. External-vendor egress is refused.
    InternalOnly,
}

impl InferenceEgressMode {
    /// The canonical wire token for this mode.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::LoopbackOnly => MODE_LOOPBACK_ONLY,
            Self::Deny => "deny",
            Self::InternalOnly => "internal-only",
        }
    }

    /// Parse a mode token (case-insensitive, trimmed). Accepts `-` / `_`
    /// separator spellings and the `local` synonym for loopback-only.
    /// An unrecognised token is `None` so the caller can decide the
    /// disposition (FBL-14: a SET-but-unrecognised value fails CLOSED to
    /// [`Self::Deny`], never silently widening egress) rather than
    /// mis-resolving.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "" | "allow" | "any" | "off" => Some(Self::Allow),
            MODE_LOOPBACK_ONLY | "loopback_only" | "loopback" | "local" | "localhost" => {
                Some(Self::LoopbackOnly)
            }
            "deny" | "refuse" | "none" => Some(Self::Deny),
            "internal-only" | "internal_only" | "internal" => Some(Self::InternalOnly),
            _ => None,
        }
    }

    /// Resolve the posture from [`ENV_INFERENCE_EGRESS`]. An UNSET var
    /// resolves to the compiled default [`Self::Allow`] (byte-identical
    /// legacy — an operator who never opted in is unaffected). A
    /// SET-but-UNRECOGNISED value fails CLOSED to [`Self::Deny`] with a
    /// one-shot WARN (FBL-14 — see [`resolve_inference_egress_mode`]).
    #[must_use]
    pub fn resolve() -> Self {
        resolve_inference_egress_mode()
    }
}

/// Resolve [`InferenceEgressMode`] from the environment.
///
/// FBL-14 (v1.0.0, T3 security posture): an unrecognised token no longer
/// silently WIDENS egress to [`InferenceEgressMode::Allow`]. An operator who
/// SET `AI_MEMORY_INFERENCE_EGRESS` at all is expressing restriction intent;
/// a typo (`deny-all`, `denied`, `local-only`, …) must not re-open
/// memory-content egress to external vendors. The unrecognised-token arm
/// therefore falls to the MOST-RESTRICTIVE-SAFE posture
/// [`InferenceEgressMode::Deny`] (fail closed — no inference client is
/// constructed, so no memory content can leave the host) with a loud one-shot
/// WARN naming the accepted tokens. This DEGRADES rather than crashes the boot
/// (the North Star manageability rule for a fleet of trillions of agents — a
/// single typo'd knob must not crash-loop the daemon; it reduces function
/// loudly and self-describes so the operator corrects it).
///
/// The UNSET arm keeps the byte-identical-legacy [`InferenceEgressMode::Allow`]
/// default so a deployment that never opted in is unchanged; only a
/// SET-but-unrecognised value is treated as fail-closed.
#[must_use]
pub fn resolve_inference_egress_mode() -> InferenceEgressMode {
    if let Some(mode) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        match p.effective_env(ENV_INFERENCE_EGRESS) {
            Some(v) => InferenceEgressMode::parse(v).unwrap_or(InferenceEgressMode::Deny),
            None if p.posture == crate::security_profile::SecurityPosture::AsiHard => {
                InferenceEgressMode::LoopbackOnly
            }
            None => InferenceEgressMode::Allow,
        }
    }) {
        return mode;
    }
    match std::env::var(ENV_INFERENCE_EGRESS) {
        Ok(v) => InferenceEgressMode::parse(&v).unwrap_or_else(|| {
            tracing::warn!(
                "unrecognised {ENV_INFERENCE_EGRESS} value {v:?} — refusing to widen \
                 inference egress on a typo; failing CLOSED to \"deny\" (no memory content \
                 leaves the host for inference). Set an explicit \
                 \"allow\" | \"loopback-only\" | \"deny\" to choose the posture."
            );
            InferenceEgressMode::Deny
        }),
        Err(_) if crate::security_profile::is_asi_hard() => InferenceEgressMode::LoopbackOnly,
        Err(_) => InferenceEgressMode::Allow,
    }
}

/// The outcome of an inference-plane egress-class gate evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDecision {
    /// The egress is permitted.
    Allow,
    /// The egress is refused. Carries the class, the (non-secret) target
    /// base URL, and a human-readable reason for the audit row + WARN.
    Refuse {
        /// The egress class refused.
        class: EgressClass,
        /// The resolved target base URL (config-class, never a secret —
        /// the api key is a separate field and is NEVER included here).
        target: String,
        /// Human-readable refusal explanation.
        reason: String,
    },
}

impl EgressDecision {
    /// Whether this decision refuses the egress.
    #[must_use]
    pub fn is_refused(&self) -> bool {
        matches!(self, Self::Refuse { .. })
    }
}

/// #4121 / #4122 — the reason an admission that erred WITHOUT a refusal
/// (`Err(EgressDecision::Allow)`, a contract break) is recorded under. It
/// fails closed like any refusal and is audited like one.
pub const NO_DECISION_REASON: &str = "admission returned no decision; failing closed";

/// #4122 — the refusal facts `(class, target, reason)` the audit row records
/// for an admission error. [`admit_inference_target`] errs only with
/// [`EgressDecision::Refuse`]; an `Allow` in the error arm is normalised to a
/// refusal of `url` under `class` with [`NO_DECISION_REASON`], so no
/// fail-closed path can skip [`refuse_inference_egress_audited`].
#[must_use]
pub fn refusal_of(
    decision: EgressDecision,
    class: EgressClass,
    url: &str,
) -> (EgressClass, String, String) {
    match decision {
        EgressDecision::Refuse {
            class,
            target,
            reason,
        } => (class, target, reason),
        EgressDecision::Allow => (class, url.to_string(), NO_DECISION_REASON.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_tokens_are_stable_and_inference_flagged() {
        assert_eq!(EgressClass::InferenceLlm.as_str(), "inference_llm");
        assert_eq!(
            EgressClass::InferenceEmbedding.as_str(),
            "inference_embedding"
        );
        assert_eq!(EgressClass::Webhook.as_str(), "webhook");
        assert!(EgressClass::InferenceLlm.is_inference());
        assert!(EgressClass::InferenceEmbedding.is_inference());
        assert!(!EgressClass::Webhook.is_inference());
        assert!(!EgressClass::Federation.is_inference());
        assert!(!EgressClass::ForensicExport.is_inference());
    }

    #[test]
    fn mode_parse_accepts_synonyms_rejects_typos() {
        assert_eq!(
            InferenceEgressMode::parse(""),
            Some(InferenceEgressMode::Allow)
        );
        assert_eq!(
            InferenceEgressMode::parse("ALLOW"),
            Some(InferenceEgressMode::Allow)
        );
        assert_eq!(
            InferenceEgressMode::parse("loopback-only"),
            Some(InferenceEgressMode::LoopbackOnly)
        );
        assert_eq!(
            InferenceEgressMode::parse("loopback_only"),
            Some(InferenceEgressMode::LoopbackOnly)
        );
        assert_eq!(
            InferenceEgressMode::parse("local"),
            Some(InferenceEgressMode::LoopbackOnly)
        );
        assert_eq!(
            InferenceEgressMode::parse("deny"),
            Some(InferenceEgressMode::Deny)
        );
        assert_eq!(InferenceEgressMode::parse("garbage"), None);
    }

    #[test]
    fn internal_only_parses_and_typo_still_denies_3822() {
        // #3822 — the new token + its synonyms parse; the unrecognised-token
        // arm is UNTOUCHED (still `None` → resolves to Deny, FBL-14).
        assert_eq!(
            InferenceEgressMode::parse("internal-only"),
            Some(InferenceEgressMode::InternalOnly)
        );
        assert_eq!(
            InferenceEgressMode::parse("internal_only"),
            Some(InferenceEgressMode::InternalOnly)
        );
        assert_eq!(
            InferenceEgressMode::parse("internal"),
            Some(InferenceEgressMode::InternalOnly)
        );
        assert_eq!(InferenceEgressMode::InternalOnly.as_str(), "internal-only");
        // presence controls: near-miss tokens still fail to a Deny disposition.
        assert_eq!(InferenceEgressMode::parse("internal-only-ish"), None);
        assert_eq!(InferenceEgressMode::parse("internalonly"), None);
    }
}
