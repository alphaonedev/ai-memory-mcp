// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 K10 — Approval API (HTTP + SSE + MCP).
//!
//! When the governance gate returns `Pending`, an operator must
//! eventually decide. v0.7.0 surfaces three transports for that
//! decision:
//!
//! 1. **HTTP** — `POST /api/v1/approvals/{pending_id}` with the body
//!    `{"decision":"approve|deny","remember":"once|session"}`.
//!    `remember='forever'` is refused (#3394). Gated behind the K7
//!    `[hooks.subscription] hmac_secret` server-wide HMAC: requests
//!    without a valid `X-AI-Memory-Signature: sha256=…` header are
//!    rejected `401`.
//! 2. **SSE** — `GET /api/v1/approvals/stream` server-sent events.
//!    Subscribers receive `approval_requested` (one per new
//!    `pending_actions` row) and `approval_decided` (one per
//!    approve/deny outcome) frames, fanned out through a process-wide
//!    `tokio::sync::broadcast` channel so multiple watchers can attach
//!    concurrently without contention on the DB lock.
//! 3. **MCP** — the existing `memory_pending_approve` /
//!    `memory_pending_reject` tools gain an optional `remember`
//!    property. The K10 contract preserves the pre-K10 schema (no new
//!    tools, no removed properties) — so existing callers keep working
//!    unchanged and only opt into `remember` when they want a
//!    session-scoped synthetic rule (`remember='forever'` is refused).
//!
//! When `remember = "session"`, K10 stamps a synthetic
//! [`SyntheticPermissionRule`] into the process-wide registry so the
//! same `(action, namespace, agent_id)` tuple auto-decides next time
//! **in this process**. `remember = "forever"` is refused with
//! [`crate::errors::msg::REMEMBER_FOREVER_UNHONOURABLE`] (#3394): the
//! registry is process-local and is lost on every MCP stdio exit, and
//! the durable store is #3580 (v1.1.0). K9 consults the registry;
//! `enforce_governance` does not.

use std::sync::OnceLock;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

mod eligibility;
mod signed_gate;
mod signed_quorum;

pub use eligibility::{
    ApproverEligibilityStep, Decision, Remember, approver_eligibility_step, honourable_remember,
};

/// Capacity of the process-wide approval broadcast channel.
///
/// Sized to absorb a brief spike of `approval_requested` /
/// `approval_decided` events without forcing a slow SSE subscriber to
/// drop frames. SSE consumers see [`broadcast::error::RecvError::Lagged`]
/// when this is exceeded; the [`approvals_sse`](crate::handlers::approvals_sse)
/// handler turns that into a `lagged` SSE event so clients can re-sync
/// via `GET /api/v1/pending`.
pub const APPROVAL_BROADCAST_CAPACITY: usize = 1024;

/// One row in the K10 synthetic-permission-rule registry.
///
/// Mirrors the shape K9's `[[permissions.rules]]` table will use
/// once K9 lands on the same branch — that way K9's loader can
/// promote these in-memory rows into config-file rows without a
/// schema translation step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticPermissionRule {
    /// `pending_actions.action_type` — `"store"`, `"delete"`, or `"promote"`.
    pub action_type: String,
    /// `pending_actions.namespace` — the namespace the original gated
    /// action targeted.
    pub namespace: String,
    /// `pending_actions.requested_by` — the agent the rule auto-decides
    /// for. `None` means "any agent in this namespace" (rare, but the
    /// K10 contract reserves the slot for fleet-wide rules).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// `"approve"` or `"deny"` — the auto-decision the gate should
    /// return next time it sees a matching tuple.
    pub decision: String,
    /// RFC3339 timestamp the rule was recorded. Surfaced in audit
    /// trails and (eventually) in K9's rule-summary doctor surface.
    pub recorded_at: String,
}

/// Process-wide registry of `remember=session` rules. Populated by
/// the K10 transports; read by K9's rule resolver. Lost on process
/// exit — never a durable store (#3394 / #3580).
static SYNTHETIC_RULES: RwLock<Vec<SyntheticPermissionRule>> = RwLock::new(Vec::new());

/// Append a synthetic rule to the registry.
///
/// Idempotent on the `(action_type, namespace, agent_id, decision)`
/// tuple — calling twice with the same tuple is a no-op (the recorded
/// timestamp from the first insert wins). Lock poisoning is treated as
/// fatal-but-recoverable: we drop the poisoned guard and proceed
/// against the inner data, mirroring the K3 `lock_permissions_mode_for_test`
/// posture.
pub fn record_synthetic_rule(rule: SyntheticPermissionRule) {
    let mut guard = SYNTHETIC_RULES
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let already = guard.iter().any(|r| {
        r.action_type == rule.action_type
            && r.namespace == rule.namespace
            && r.agent_id == rule.agent_id
            && r.decision == rule.decision
    });
    if !already {
        guard.push(rule);
    }
}

/// Snapshot the registry. Returns a clone so callers can release the
/// read lock immediately.
#[must_use]
pub fn list_synthetic_rules() -> Vec<SyntheticPermissionRule> {
    SYNTHETIC_RULES
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Test-only: clear the registry. Production code never resets the
/// registry mid-process; tests use this to assert against a clean slate.
#[doc(hidden)]
pub fn clear_synthetic_rules_for_test() {
    if let Ok(mut g) = SYNTHETIC_RULES.write() {
        g.clear();
    }
}

/// One frame on the SSE stream.
///
/// Two variants today:
///   - `ApprovalRequested` — fired when a `pending_actions` row is
///     inserted (governance gate returned `Pending`).
///   - `ApprovalDecided` — fired when an approve/reject decision is
///     finalised (any of the three K10 transports).
///
/// Both carry the pending-action id so subscribers can round-trip back
/// through `GET /api/v1/pending/{id}` for the full row payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ApprovalEvent {
    ApprovalRequested {
        pending_id: String,
        action_type: String,
        namespace: String,
        requested_by: String,
        requested_at: String,
    },
    ApprovalDecided {
        pending_id: String,
        decision: String,
        decided_by: String,
        remember: String,
        /// Originating namespace of the pending row this decision
        /// targets. Required by the K10 SSE filter (review #628
        /// blocker C2): without it the receive-side filter cannot
        /// scope the event to the right tenant.
        #[serde(default)]
        namespace: String,
        /// Original requester for the pending row this decision
        /// targets. Same rationale as `namespace` — the decision
        /// frame is delivered to the original requester even if a
        /// different operator pressed the approve button.
        #[serde(default)]
        requested_by: String,
    },
}

impl ApprovalEvent {
    /// Tenant agent the event belongs to — `requested_by` for both
    /// variants. Used by the SSE handler to scope broadcasts to the
    /// originating agent (review #628 blocker C2).
    #[must_use]
    pub fn tenant_agent_id(&self) -> &str {
        match self {
            ApprovalEvent::ApprovalRequested { requested_by, .. }
            | ApprovalEvent::ApprovalDecided { requested_by, .. } => requested_by.as_str(),
        }
    }

    /// Namespace the event belongs to. Used by the SSE handler in
    /// concert with K9's permission rules to decide whether a
    /// subscriber may see a cross-agent event.
    #[must_use]
    pub fn tenant_namespace(&self) -> &str {
        match self {
            ApprovalEvent::ApprovalRequested { namespace, .. }
            | ApprovalEvent::ApprovalDecided { namespace, .. } => namespace.as_str(),
        }
    }
}

/// Process-wide broadcast channel for [`ApprovalEvent`]. Lazily
/// initialised on first subscribe / publish — the server's HTTP layer
/// touches it from `handlers::approvals_sse` and the publish side fires
/// from `handlers::approve_via_approval_api`,
/// `subscriptions::dispatch_approval_requested`, and the MCP
/// approve/reject handlers.
static APPROVAL_BUS: OnceLock<broadcast::Sender<ApprovalEvent>> = OnceLock::new();

fn bus() -> &'static broadcast::Sender<ApprovalEvent> {
    APPROVAL_BUS.get_or_init(|| {
        let (tx, _rx) = broadcast::channel(APPROVAL_BROADCAST_CAPACITY);
        tx
    })
}

/// Publish an [`ApprovalEvent`] to all SSE subscribers.
///
/// No subscribers → swallowed silently (the `broadcast::Sender::send`
/// `Err(SendError(_))` branch is the documented "no receivers" outcome
/// and is never an error in this codebase: SSE is best-effort and we
/// must not fail the underlying approve/reject path on a missing
/// subscriber).
pub fn publish(event: ApprovalEvent) {
    let _ = bus().send(event);
}

/// Subscribe to the process-wide approval bus. Returns a fresh
/// [`broadcast::Receiver`] that will see every event published AFTER
/// this call (broadcast channels do not replay history — that's what
/// `GET /api/v1/pending` is for).
#[must_use]
pub fn subscribe() -> broadcast::Receiver<ApprovalEvent> {
    bus().subscribe()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialise the unit tests that mutate the global registry —
    /// `cargo test` runs tests in parallel by default and the
    /// `SYNTHETIC_RULES` static is shared across them.
    fn registry_lock() -> std::sync::MutexGuard<'static, ()> {
        use std::sync::Mutex;
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn record_and_list_round_trip() {
        let _g = registry_lock();
        clear_synthetic_rules_for_test();
        let rule = SyntheticPermissionRule {
            action_type: "store".into(),
            namespace: "scratch".into(),
            agent_id: Some("alice".into()),
            decision: "approve".into(),
            recorded_at: "2026-05-05T00:00:00Z".into(),
        };
        record_synthetic_rule(rule.clone());
        let snap = list_synthetic_rules();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0], rule);
    }

    #[test]
    fn record_synthetic_rule_is_idempotent() {
        let _g = registry_lock();
        clear_synthetic_rules_for_test();
        let rule = SyntheticPermissionRule {
            action_type: "delete".into(),
            namespace: "ns".into(),
            agent_id: Some("bob".into()),
            decision: "deny".into(),
            recorded_at: "2026-05-05T00:00:00Z".into(),
        };
        record_synthetic_rule(rule.clone());
        // Second call with a later timestamp must not double the row.
        let mut later = rule.clone();
        later.recorded_at = "2099-01-01T00:00:00Z".into();
        record_synthetic_rule(later);
        let snap = list_synthetic_rules();
        assert_eq!(snap.len(), 1);
        // First-writer-wins on the timestamp.
        assert_eq!(snap[0].recorded_at, "2026-05-05T00:00:00Z");
    }

    #[tokio::test]
    async fn publish_and_subscribe_round_trip() {
        let mut rx = subscribe();
        let evt = ApprovalEvent::ApprovalRequested {
            pending_id: "pa-1".into(),
            action_type: "store".into(),
            namespace: "scratch".into(),
            requested_by: "alice".into(),
            requested_at: "2026-05-05T00:00:00Z".into(),
        };
        publish(evt.clone());
        let received = rx.recv().await.expect("recv");
        match received {
            ApprovalEvent::ApprovalRequested { pending_id, .. } => assert_eq!(pending_id, "pa-1"),
            _ => panic!("wrong variant"),
        }
    }
}

/// R40 (#1957) — human-key-signed approvals, m-of-n quorum, and typed
/// escalation routing to the approval gate.
///
/// Before R40 a pending/escalated operation cleared on a self-asserted
/// approver *string* ([`crate::storage::approve_with_approver_type`]); this
/// module adds a cryptographic layer where the approval of a
/// pending/escalated operation is authorized by an Ed25519 signature from an
/// **enrolled** operator/approver key.
///
/// # Cryptographically enforced (ATTESTABLE) vs operational
///
/// **Cryptographically enforced.** Every approval carries a detached Ed25519
/// signature over the domain-separated approval pre-image
/// ([`signed::approval_signing_bytes`]), verified with `verify_strict`
/// against an *enrolled* approver public key. A forged signature (bad bytes
/// or wrong key) is rejected ([`signed::QuorumError::Forged`]); a signer whose
/// key is not enrolled is rejected ([`signed::QuorumError::Unenrolled`]). The
/// m-of-n quorum counts *distinct* valid enrolled signers, so a duplicated
/// signature can never inflate the tally.
///
/// **Operational (NOT a cryptographic property).** The enrollment set — WHO
/// is a legitimate approver — is a custody decision the operator controls via
/// `AI_MEMORY_OPERATOR_PUBKEY` / `AI_MEMORY_APPROVER_PUBKEYS`. The
/// "30-minute airgapped operability" claim is an SLO demonstrated by an
/// offline integration test (`tests/r40_airgapped_approval.rs`), not a signed
/// attestation.
pub mod signed {
    pub use super::signed_gate::{
        ESCALATED_FROM_RULE_KEY, ESCALATION_REASON_KEY, GateVerdict, REQUIRES_SIGNED_APPROVAL_KEY,
        evaluate_signed_approval_gate, namespace_requires_signed_approval,
        parse_presented_approvals, pending_requires_signed_approval, record_quorum_event,
    };
    pub use super::signed_gate::{
        EscalationDeferrer, EscalationIntent, route_escalation_to_approval_gate_with,
    };
    pub use super::signed_quorum::{
        APPROVAL_DOMAIN, APPROVAL_THRESHOLD_ENV, APPROVER_PUBKEYS_ENV, QuorumError, QuorumMet,
        SIGNED_QUORUM_FIELD, SIGNED_QUORUM_NOT_YET_MET, SIGNED_VOTES_FIELD, SignedApproval,
        approval_signing_bytes, approval_threshold, enrolled_approver_keys,
        parse_approval_threshold, signed_approval_rejected, verify_quorum, verify_quorum_from_env,
    };

    /// Process-wide single-use execution-exemption registry (R40 #2991).
    ///
    /// When a signed-approval quorum is met and the approved pending is
    /// replayed via `execute_pending_action`, the `store` write re-enters the
    /// L1-6 producer ([`crate::storage::GOVERNANCE_PRE_WRITE`]), whose rule
    /// STILL escalates — which, without an exemption, would re-queue the
    /// already-approved write forever. The exemption lets that ONE write
    /// through.
    ///
    /// The set holds `cid`s ([`execution_exemption_cid`]) that are content- +
    /// identity-bound (agent_id, namespace, title, kind, content — NOT the
    /// volatile id / timestamps `execute_pending_action` re-stamps). It is
    /// NEVER namespace-scoped and NEVER "any approved store": an exemption
    /// admits only a write whose content hashes to exactly the approved
    /// pending's payload, and is CONSUMED on first match
    /// ([`consume_execution_exemption`]) — closing the CWE-306 replay class the
    /// ballot flagged (residual risk #1).
    static EXECUTION_EXEMPTIONS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, String>>,
    > = std::sync::OnceLock::new();

    fn exemptions() -> &'static std::sync::Mutex<std::collections::HashMap<String, String>> {
        EXECUTION_EXEMPTIONS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
    }

    /// The content- + identity-bound exemption key for a memory about to be
    /// (re-)written. Deliberately EXCLUDES `created_at` (and the id / updated_at
    /// / access_count fields) because [`crate::storage::execute_pending_action`]
    /// re-stamps those on replay — so the key computed at approve time
    /// (over the stored payload) matches the key the L1-6 producer computes
    /// over the re-stamped memory. `content` enters via the SHA-256 digest term
    /// of [`crate::identity::cid::canonical_cid_preimage`], so two writes that
    /// differ in ANY of (agent_id, namespace, title, kind, content) get
    /// distinct keys — an exemption can never leak to a different write.
    #[must_use]
    pub fn execution_exemption_cid(mem: &crate::models::Memory) -> String {
        let agent_id = mem
            .metadata
            .get("agent_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let preimage = crate::identity::cid::canonical_cid_preimage(
            agent_id,
            &mem.namespace,
            &mem.title,
            mem.memory_kind.as_str(),
            // created_at deliberately omitted — see doc above.
            "",
            &mem.content,
        );
        crate::identity::cid::compute_cid(&preimage)
    }

    /// RAII guard that removes the execution exemption it registered when it
    /// drops — guaranteeing SINGLE-USE even if the L1-6 producer never consumed
    /// it (e.g. the replay took a non-`store` arm, or execute errored before
    /// the write). Held across the `execute_pending_action` call and dropped
    /// immediately after.
    #[must_use = "the exemption is removed when this guard drops; hold it across execute_pending_action"]
    pub struct ExemptionGuard {
        cid: String,
    }

    impl Drop for ExemptionGuard {
        fn drop(&mut self) {
            if let Ok(mut g) = exemptions().lock() {
                g.remove(&self.cid);
            }
        }
    }

    /// Register a single-use execution exemption bound to `(pending_id, cid)`.
    /// The returned [`ExemptionGuard`] MUST be held across the downstream
    /// `execute_pending_action` and dropped right after. The `pending_id` is
    /// retained for forensic attribution; the L1-6 producer matches on `cid`.
    #[must_use]
    pub fn register_execution_exemption(pending_id: &str, cid: &str) -> ExemptionGuard {
        if let Ok(mut g) = exemptions().lock() {
            g.insert(cid.to_string(), pending_id.to_string());
        }
        ExemptionGuard {
            cid: cid.to_string(),
        }
    }

    /// Build the single-use [`ExemptionGuard`] a funnel must hold across
    /// `execute_pending_action` after a signed-approval quorum is met. Returns
    /// `None` when the stored payload is not a replayable `store` memory (a
    /// non-`store` action's replay never re-enters the L1-6 `store` producer,
    /// so it needs no exemption). The guard is CID-bound to exactly this
    /// pending's content, so it can admit only the approved write.
    #[must_use]
    pub fn exemption_guard_for_pending(
        pending_id: &str,
        stored_payload: &serde_json::Value,
    ) -> Option<ExemptionGuard> {
        let mem: crate::models::Memory = serde_json::from_value(stored_payload.clone()).ok()?;
        let cid = execution_exemption_cid(&mem);
        Some(register_execution_exemption(pending_id, &cid))
    }

    /// Consume the execution exemption for `cid`: returns `true` (and REMOVES
    /// the entry — single-use) iff a matching exemption was registered. Called
    /// by the L1-6 producer's `Escalate` arm to let an already-approved,
    /// quorum-met write replay through exactly once. A write whose `cid` is not
    /// registered returns `false` and is escalated normally — this
    /// discrimination is the load-bearing control proven by
    /// `scripts/check-cert-removal-proof.sh` (mutating it to `return true`
    /// re-opens the replay-bypass class and reds the negative-control test).
    #[must_use]
    pub fn consume_execution_exemption(cid: &str) -> bool {
        match exemptions().lock() {
            Ok(mut g) => g.remove(cid).is_some(),
            // Fail-closed: a poisoned registry never grants an exemption.
            Err(_) => false,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use base64::Engine;
        use ed25519_dalek::{Signer, SigningKey};

        /// Deterministic, rng-free keypair from a 32-byte seed. Distinct seeds
        /// within a test yield distinct keys; no `rand` dependency needed.
        fn kp(seed: u8) -> SigningKey {
            SigningKey::from_bytes(&[seed; 32])
        }
        fn pk_str(sk: &SigningKey) -> String {
            base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes())
        }
        fn sign(sk: &SigningKey, pending_id: &str) -> SignedApproval {
            let msg = approval_signing_bytes(pending_id, super::super::Decision::Approve);
            SignedApproval {
                signer_pubkey_b64: pk_str(sk),
                signature_b64: base64::engine::general_purpose::STANDARD
                    .encode(sk.sign(&msg).to_bytes()),
            }
        }

        // --- R40 (#2991/#2355) chokepoint helper ---

        #[test]
        fn gate_fails_closed_when_stored_flag_requires_but_no_sigs() {
            let _ = crate::identity::test_key_dir::install();
            let payload = serde_json::json!({ REQUIRES_SIGNED_APPROVAL_KEY: true });
            let v = evaluate_signed_approval_gate(
                &payload,
                "pa-req",
                super::super::Decision::Approve,
                &[],
                false,
            );
            assert!(
                matches!(v, GateVerdict::Refused(_)),
                "missing-when-required (stored flag) must fail closed: {v:?}"
            );
        }

        #[test]
        fn gate_fails_closed_when_namespace_term_requires_but_no_sigs() {
            let _ = crate::identity::test_key_dir::install();
            // No stored flag on the payload — term (2) alone engages the gate.
            let payload = serde_json::json!({ "k": "v" });
            let v = evaluate_signed_approval_gate(
                &payload,
                "pa-ns",
                super::super::Decision::Approve,
                &[],
                true,
            );
            assert!(
                matches!(v, GateVerdict::Refused(_)),
                "namespace-policy term must engage the gate without the stored flag: {v:?}"
            );
        }

        #[test]
        fn gate_engages_when_sig_presented_even_if_not_required() {
            let _ = crate::identity::test_key_dir::install();
            // No requirement, but a signature IS presented → the gate runs
            // (never silently ignored) and fails closed absent a met quorum.
            let stranger = kp(2);
            let payload = serde_json::json!({ "k": "v" });
            let v = evaluate_signed_approval_gate(
                &payload,
                "pa-str",
                super::super::Decision::Approve,
                &[sign(&stranger, "pa-str")],
                false,
            );
            assert!(
                matches!(v, GateVerdict::Refused(_)),
                "a presented signature must engage the gate fail-closed: {v:?}"
            );
        }

        // --- R40 (#2991) single-use execution exemption ---

        fn mem_fixture(ns: &str, content: &str) -> crate::models::Memory {
            crate::models::Memory {
                namespace: ns.to_string(),
                title: "t".to_string(),
                content: content.to_string(),
                metadata: serde_json::json!({ "agent_id": "ai:alice" }),
                ..crate::models::Memory::default()
            }
        }

        #[test]
        fn exemption_cid_stable_across_execute_restamp() {
            let mut a = mem_fixture("proj", "the body");
            a.id = "id-A".to_string();
            a.created_at = "2026-01-01T00:00:00Z".to_string();
            a.updated_at = "2026-01-01T00:00:00Z".to_string();
            a.access_count = 0;
            let cid_before = execution_exemption_cid(&a);
            // Mimic execute_pending_action's replay re-stamp.
            a.id = "id-B".to_string();
            a.created_at = "2026-09-09T09:09:09Z".to_string();
            a.updated_at = "2026-09-09T09:09:09Z".to_string();
            a.access_count = 42;
            assert_eq!(
                cid_before,
                execution_exemption_cid(&a),
                "re-stamp must not change the cid"
            );
        }

        #[test]
        fn exemption_cid_differs_on_different_content() {
            let x = mem_fixture("proj", "alpha");
            let y = mem_fixture("proj", "beta");
            assert_ne!(execution_exemption_cid(&x), execution_exemption_cid(&y));
        }

        #[test]
        fn exemption_is_single_use_and_discriminates() {
            let m = mem_fixture("exempt-ns", "unique-content-xyz");
            let cid = execution_exemption_cid(&m);
            // Unregistered → not exempt.
            assert!(!consume_execution_exemption(&cid));
            let guard = register_execution_exemption("pa-1", &cid);
            // A DIFFERENT cid is never exempt.
            assert!(!consume_execution_exemption("b3:different"));
            // Registered cid consumes exactly once.
            assert!(consume_execution_exemption(&cid));
            assert!(
                !consume_execution_exemption(&cid),
                "single-use: second consume is denied"
            );
            drop(guard);
        }

        #[test]
        fn exemption_guard_drop_removes_unconsumed() {
            let m = mem_fixture("exempt-ns2", "another-body");
            let cid = execution_exemption_cid(&m);
            {
                let _g = register_execution_exemption("pa-2", &cid);
            } // guard drops here without consume
            assert!(
                !consume_execution_exemption(&cid),
                "an unconsumed exemption must be removed on guard drop"
            );
        }
    }
}
