// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #1963 (R68 / D14) — inference-plane egress-class gate + signed
//! refusals.
//!
//! ## What this is
//!
//! The substrate ships bytes off-host through several distinct lanes.
//! [`EgressClass`] is the D14 taxonomy that NAMES those lanes so a gate
//! decision or an audit row can carry the class it applies to. #1963
//! extends the substrate's default-deny-able egress posture — previously
//! wired only on the webhook (SSRF-guarded), federation (peer-enrollment),
//! and forensic-export (secret-screened) lanes — to the **inference
//! plane**: the outbound POSTs that ship memory content to an LLM /
//! embedding vendor at the semantic / smart tiers ([`EgressClass::InferenceLlm`]
//! and [`EgressClass::InferenceEmbedding`]).
//!
//! ## The knob
//!
//! [`ENV_INFERENCE_EGRESS`] (`AI_MEMORY_INFERENCE_EGRESS`) selects the
//! posture:
//!
//! - `allow` (compiled default) — any resolved inference target is
//!   permitted (byte-identical to pre-#1963 behaviour).
//! - `loopback-only` — only loopback / localhost inference targets are
//!   permitted (local Ollama / self-hosted TEI on `127.0.0.1`); an
//!   external-vendor target is REFUSED.
//! - `deny` — every inference-plane egress is REFUSED (the keyword-only
//!   posture: no memory content ever leaves the host for inference).
//!
//! The `asi-hard` procurement posture (#1961, [`crate::security_profile`])
//! does NOT force this knob today — inference egress is a deployment
//! choice (a hardened deployment that still runs a local Ollama wants
//! `loopback-only`, one that is fully air-gapped wants `deny`), so the
//! `asi-hard` config TEMPLATE (`docs/deploy/`, #1962) sets it explicitly
//! rather than the posture pinning a single value.
//!
//! ## Enforced vs advisory
//!
//! - **ENFORCED (hard).** When the gate refuses, the inference client is
//!   NOT constructed at the boot chokepoints ([`crate::daemon_runtime::build_llm_client`],
//!   [`crate::daemon_runtime::build_embedder`], and the MCP stdio init in
//!   `src/mcp/mod.rs`). A `None` client means no memory content can be
//!   POSTed to the refused vendor — the enforcement is the absence of the
//!   egress path, not a per-request check that could be bypassed.
//! - **ADVISORY / best-effort (the audit row).** The signed refusal
//!   ([`emit_inference_egress_refusal`]) is appended to the append-only
//!   `signed_events` chain when a db connection is reachable at the boot
//!   site; it is substrate-emitted (daemon-signed when a key is enrolled,
//!   else `unsigned`), mirroring the `reflection.decorrelation_refused`
//!   precedent. If the db cannot be opened at that moment the enforcement
//!   still holds (client stays `None`); only the audit row is skipped with
//!   a WARN. Ephemeral CLI one-shots that do not hold a daemon db handle
//!   log the WARN without an audit row.

mod admission;
mod audit;
mod policy;

pub use admission::{
    PinnedTarget, admit_inference_target, evaluate_inference_egress,
    evaluate_inference_egress_resolved, target_is_loopback,
};
pub use audit::emit_inference_egress_refusal;
pub use audit::{audit_refusal_on, emit_unrecorded};
pub use policy::{
    ENV_INFERENCE_EGRESS, EgressClass, EgressDecision, InferenceEgressMode, MODE_LOOPBACK_ONLY,
    NO_DECISION_REASON, refusal_of, resolve_inference_egress_mode,
};

/// #4121 — why [`admitted_blocking_client`] produced no client.
#[derive(Debug)]
pub enum AdmittedClientError {
    /// The posture refused the target: no client was built, no connection
    /// was opened and no credential was attached.
    Refused {
        /// The posture in force when the target was refused.
        mode: InferenceEgressMode,
        /// The refusal reason (never embeds the target URL).
        reason: String,
    },
    /// The posture admitted the target but the client could not be built.
    Build(reqwest::Error),
}

/// #4121 — the admission funnel for a blocking inference client built
/// outside the boot chokepoints (the `doctor` reachability probes). It
/// resolves the `AI_MEMORY_INFERENCE_EGRESS` posture, admits `url` under it
/// BEFORE any client exists, and under `internal-only` pins the resolved
/// addresses with proxies off, exactly like `llm::apply_internal_egress_pin`.
/// Redirects are never followed, so an admitted endpoint cannot bounce the
/// probe (or its key) to a target the posture would refuse.
///
/// # Errors
/// [`AdmittedClientError::Refused`] when the posture refuses `url` (an
/// admission error that carries no refusal also fails closed here);
/// [`AdmittedClientError::Build`] when reqwest cannot build the client.
pub fn admitted_blocking_client(
    class: EgressClass,
    url: &str,
    timeout: std::time::Duration,
) -> std::result::Result<reqwest::blocking::Client, AdmittedClientError> {
    let mode = resolve_inference_egress_mode();
    let pin = match admit_inference_target(mode, class, url) {
        Ok(pin) => pin,
        Err(EgressDecision::Refuse { reason, .. }) => {
            return Err(AdmittedClientError::Refused { mode, reason });
        }
        Err(EgressDecision::Allow) => {
            return Err(AdmittedClientError::Refused {
                mode,
                reason: NO_DECISION_REASON.to_string(),
            });
        }
    };
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(pin) = pin {
        builder = builder.resolve_to_addrs(&pin.host, &pin.addrs).no_proxy();
    }
    builder.build().map_err(AdmittedClientError::Build)
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    // v1.0.0 FBL-14 (T3 security posture) regression: a SET-but-unrecognised
    // `AI_MEMORY_INFERENCE_EGRESS` value must NOT silently WIDEN egress to
    // `Allow`. A restriction-intending operator who typos the token (e.g.
    // `deny-all`, `denied`, `local-only`) must fail CLOSED to the
    // most-restrictive-safe posture `Deny`, never re-open memory-content
    // egress to external vendors. The UNSET arm stays byte-identical-legacy
    // `Allow` so a deployment that never opted in is unaffected.
    #[test]
    fn unrecognised_token_fails_closed_to_deny_not_allow_fbl_14() {
        // Serialize with the crate-canonical env guard so a concurrent
        // env-reading test cannot observe our mutation.
        let _guard = crate::config::test_env_lock();

        // Snapshot + restore the prior value so we leave the env pristine.
        let prior = std::env::var(ENV_INFERENCE_EGRESS).ok();
        let restore = |prior: &Option<String>| {
            // SAFETY: serialized by `test_env_lock`; no other thread mutates
            // the process env concurrently (mirrors the crate's env-test
            // convention, e.g. `src/config.rs` / `src/security_profile.rs`).
            match prior {
                Some(v) => unsafe { std::env::set_var(ENV_INFERENCE_EGRESS, v) },
                None => unsafe { std::env::remove_var(ENV_INFERENCE_EGRESS) },
            }
        };

        // Several plausible typos of a RESTRICTION intent — each must fail
        // CLOSED to `Deny`, and in particular must NOT resolve to `Allow`.
        for typo in ["deny-all", "denied", "local-only", "loopbackonly", "xyzzy"] {
            // SAFETY: serialized by `test_env_lock` (see above).
            unsafe { std::env::set_var(ENV_INFERENCE_EGRESS, typo) };
            let resolved = resolve_inference_egress_mode();
            assert_eq!(
                resolved,
                InferenceEgressMode::Deny,
                "unrecognised token {typo:?} must fail CLOSED to Deny (FBL-14)"
            );
            assert_ne!(
                resolved,
                InferenceEgressMode::Allow,
                "unrecognised token {typo:?} must NEVER widen to Allow (FBL-14)"
            );
        }

        // A recognised token still resolves normally (the typo path is the
        // only behaviour change).
        // SAFETY: serialized by `test_env_lock` (see above).
        unsafe { std::env::set_var(ENV_INFERENCE_EGRESS, "loopback-only") };
        assert_eq!(
            resolve_inference_egress_mode(),
            InferenceEgressMode::LoopbackOnly
        );

        // The UNSET arm keeps the byte-identical-legacy Allow default.
        // SAFETY: serialized by `test_env_lock` (see above).
        unsafe { std::env::remove_var(ENV_INFERENCE_EGRESS) };
        assert_eq!(resolve_inference_egress_mode(), InferenceEgressMode::Allow);

        restore(&prior);
    }
}
