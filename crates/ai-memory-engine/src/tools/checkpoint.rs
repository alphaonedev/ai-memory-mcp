// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.0 Pillar 1 (#1709) — `memory_checkpoint_*` MCP stdio tools. Thin
//! wrappers over the `crate::checkpoints` sqlite free-functions that expose the
//! attested-checkpoint coordination substrate (ROADMAP §11.4) to MCP callers.
//! Mirrors the `crate::signals` / `mcp::tools::signal` split: the handlers hold
//! a bare `rusqlite::Connection` (not a SAL store), so they call the
//! free-functions directly. `handle_checkpoint_resolve` additionally takes the
//! dispatch context's `active_keypair` so the resolution is Ed25519-attested in
//! place via [`crate::checkpoints::resolve`] when a signing keypair is
//! available.

use crate::param_names;
use serde_json::{Value, json};

#[path = "checkpoint/handlers.rs"]
mod handlers;
#[path = "checkpoint/schema.rs"]
mod schema;

use handlers::RESP_CHECKPOINT;
pub use handlers::{
    handle_checkpoint_query, handle_checkpoint_resolve, handle_checkpoint_verify,
    handle_checkpoint_verify_for_caller,
};
#[allow(unused_imports)]
pub use schema::{
    CheckpointCreateRequest, CheckpointQueryRequest, CheckpointResolveRequest,
    CheckpointVerifyRequest,
};
pub use schema::{
    CheckpointCreateTool, CheckpointQueryTool, CheckpointResolveTool, CheckpointVerifyTool,
};

/// MCP handler for `memory_checkpoint_create`. Builds a
/// [`crate::models::Checkpoint`] from the request params in the
/// [`crate::models::CheckpointState::Pending`] state, inserts it, and returns
/// the created checkpoint as JSON plus its id.
///
/// When `compaction_snapshot` (`#10842`) is supplied, delegates to
/// [`handle_checkpoint_create_with_signer`] using the daemon fallback signer.
///
/// # Errors
/// Insert failure renders the closed storage class (driver detail stays on the operator log).
/// Typed error returned by signer-/caller-aware checkpoint handlers (`QUAL-6` / `#3688`).
/// Storage failures are sanitized via `crate::error_text::mcp_foreign_err` prior to wrapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointToolError(String);

impl CheckpointToolError {
    /// Convert into the caller-facing MCP error string.
    #[must_use]
    pub fn into_wire_message(self) -> String {
        self.0
    }
}

impl std::fmt::Display for CheckpointToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CheckpointToolError {}

impl From<String> for CheckpointToolError {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for CheckpointToolError {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

pub fn handle_checkpoint_create(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    handle_checkpoint_create_with_signer(conn, params, None, None)
        .map_err(CheckpointToolError::into_wire_message)
}

/// Signer- and caller-aware MCP handler for `memory_checkpoint_create`
/// (`#10842`). When `compaction_snapshot` is present, validates, secret-screens,
/// fingerprints referenced memories, signs with `keypair` (or daemon fallback),
/// and persists a lossless compaction snapshot anchor.
///
/// # Errors
/// Returns an exact validation or closed storage error.
pub fn handle_checkpoint_create_with_signer(
    conn: &rusqlite::Connection,
    params: &Value,
    keypair: Option<&crate::identity::keypair::AgentKeypair>,
    caller: Option<&str>,
) -> Result<Value, CheckpointToolError> {
    if let Some(raw_snapshot) = params
        .get(param_names::COMPACTION_SNAPSHOT)
        .filter(|v| !v.is_null())
    {
        let namespace = params
            .get(param_names::NAMESPACE)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let mut title = params
            .get(param_names::TITLE)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let created_by = params
            .get(param_names::CREATED_BY)
            .and_then(Value::as_str)
            .map(str::to_string);
        crate::coordination_guard::require_namespace(&namespace)?;
        crate::coordination_guard::require_text(
            param_names::TITLE,
            &title,
            crate::coordination_guard::MAX_TEXT_FIELD_BYTES,
        )?;
        let created_by = crate::coordination_guard::resolve_actor(created_by.as_deref())?;
        if !crate::federation::receive_auth::inbound_checkpoint_kind_authorized(
            crate::models::ConditionType::ConditionPredicate,
            &namespace,
            None,
        ) {
            return Err(CheckpointToolError(format!(
                "namespace '{namespace}' names a substrate-reserved checkpoint anchor and cannot be created by a caller"
            )));
        }
        let mut screened_snapshot = raw_snapshot.clone();
        crate::coordination_guard::require_payload_size(
            param_names::COMPACTION_SNAPSHOT,
            &screened_snapshot,
        )?;
        crate::secret_screen::screen_text_field_for_caller(&mut title)
            .map_err(|r| CheckpointToolError(r.to_string()))?;
        crate::secret_screen::screen_json_field_for_caller(&mut screened_snapshot)
            .map_err(|r| CheckpointToolError(r.to_string()))?;
        let parsed =
            crate::models::compaction_anchor::CompactionSnapshotInput::parse(&screened_snapshot)?;
        let created = crate::checkpoints::compaction::create_compaction_anchor(
            conn,
            &namespace,
            &title,
            &created_by,
            caller,
            &parsed,
            keypair,
        )
        .map_err(|e| {
            CheckpointToolError(crate::error_text::mcp_foreign_err(
                "compaction_anchor_create",
                e,
            ))
        })?;
        return Ok(json!({
            (param_names::ID): created.anchor_id,
            "anchor_id": created.anchor_id,
            "compaction_anchor_ref": created.compaction_anchor_ref,
            "snapshot_sha256": created.snapshot_sha256,
            (crate::models::field_names::ATTEST_LEVEL): created.attest_level,
            "chain_head_seq": created.chain_head_seq,
            "fingerprinted_memories": created.fingerprinted_memories,
            (RESP_CHECKPOINT): serde_json::to_value(&created.checkpoint)
                .map_err(|e| CheckpointToolError(e.to_string()))?,
        }));
    }
    let namespace = params
        .get(param_names::NAMESPACE)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let mut title = params
        .get(param_names::TITLE)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    // #3007 (code half) — a caller-supplied `condition_type` that names no known
    // variant is a security-typed discriminator; REJECT it (like
    // `action_transition` / `check_agent_action` reject an unknown state/kind)
    // instead of silently coercing to `Approval` — a caller asking for `quorum`
    // must never get an `approval` gate. An ABSENT value still defaults.
    //
    // NOTE (#3007 epoch half, DEFERRED to a 5-agent vote): whether the LOCAL
    // MCP resolve lane must additionally gate a caller-mintable, caller-
    // resolvable `epoch_advance` freeze anchor (the federation lane gates it via
    // the per-resolution enrolled-key signature, env #125) is a T3 posture
    // decision left OUT of this change. Only the silent-coercion half is fixed
    // here; the epoch-advance local-gate design is untouched.
    let condition_type = match params
        .get(param_names::CONDITION_TYPE)
        .and_then(Value::as_str)
    {
        Some(s) => crate::models::ConditionType::from_str(s)
            .ok_or_else(|| CheckpointToolError(format!("invalid condition_type: {s}")))?,
        None => crate::models::ConditionType::default(),
    };
    let mut condition = params
        .get(param_names::CONDITION)
        .cloned()
        .unwrap_or_else(|| json!({}));
    let created_by = params
        .get(param_names::CREATED_BY)
        .and_then(Value::as_str)
        .map(str::to_string);
    let deadline_at = params.get(param_names::DEADLINE_AT).and_then(Value::as_i64);
    let mut metadata = params
        .get(param_names::METADATA)
        .cloned()
        .unwrap_or_else(|| json!({}));

    // #2998 — validate the coordination create inputs + resolve an always-
    // attributed actor. #2994 — screen the caller-origin credential vectors
    // (title / condition / metadata) before the direct insert.
    crate::coordination_guard::require_namespace(&namespace)?;
    crate::coordination_guard::require_text(
        param_names::TITLE,
        &title,
        crate::coordination_guard::MAX_TEXT_FIELD_BYTES,
    )?;
    crate::coordination_guard::require_payload_size(param_names::CONDITION, &condition)?;
    let created_by = crate::coordination_guard::resolve_actor(created_by.as_deref())?;
    crate::secret_screen::screen_text_field_for_caller(&mut title)
        .map_err(|r| CheckpointToolError(r.to_string()))?;
    crate::secret_screen::screen_json_field_for_caller(&mut condition)
        .map_err(|r| CheckpointToolError(r.to_string()))?;
    if !metadata.is_null() {
        crate::secret_screen::screen_json_field_for_caller(&mut metadata)
            .map_err(|r| CheckpointToolError(r.to_string()))?;
    }

    let cp = crate::models::Checkpoint {
        id: uuid::Uuid::new_v4().to_string(),
        namespace,
        title,
        condition_type,
        condition,
        state: crate::models::CheckpointState::Pending,
        created_by,
        resolved_by: None,
        resolution: None,
        resolution_note: None,
        signature: vec![],
        resolver_pubkey: vec![],
        created_at: chrono::Utc::now().timestamp(),
        deadline_at,
        resolved_at: None,
        metadata,
    };

    // #1807 — validate supplied metadata size + charge the creator's
    // per-namespace storage quota for the condition + metadata payload
    // (storage_only). An unspecified-creator checkpoint (empty `created_by`)
    // is not charged. Metadata defaults to an empty object, but an explicit
    // JSON null is not a validatable object, so validation only runs when a
    // metadata object was supplied. T-exempt precedent-copy; 5-agent review
    // (memory `4d3ea1c5`) deemed #1807 legitimate.
    if !cp.metadata.is_null() {
        crate::validate::validate_metadata(&cp.metadata)
            .map_err(|e| CheckpointToolError(e.to_string()))?;
    }
    if !cp.created_by.is_empty() {
        let bytes =
            crate::quotas::coordination_payload_bytes(&[&cp.title], &[&cp.condition, &cp.metadata]);
        crate::storage::quotas_sqlite::check_and_record_storage_only(
            conn,
            &cp.created_by,
            &cp.namespace,
            bytes,
        )
        .map_err(|e| {
            CheckpointToolError(crate::error_text::mcp_foreign_err(
                "check_and_record_storage_only",
                e,
            ))
        })?;
    }

    // PR-1 / L5 (#2708-sibling, CWE-284) — close the LOCAL creation path too: a
    // caller must NOT be able to create a PENDING checkpoint whose kind/namespace
    // names a substrate-RESERVED anchor (audit-head witness, governance verdict/
    // enforcement, peer-head entanglement, re-anchor). The
    // substrate emits its OWN anchors via `crate::checkpoints::insert` directly
    // (bypassing this handler), so this refusal never blocks a legitimate
    // substrate emission — only a caller minting a reserved-kind pending anchor
    // that a later resolution could then steer the audit-signal spine with.
    // Reuses the SAME pure predicate as the federation ingress (`stored = None`
    // — there is no pre-existing row on a create).
    if !crate::federation::receive_auth::inbound_checkpoint_kind_authorized(
        cp.condition_type,
        &cp.namespace,
        None,
    ) {
        return Err(CheckpointToolError(format!(
            "condition_type '{}' / namespace '{}' names a substrate-reserved checkpoint \
             anchor and cannot be created by a caller",
            cp.condition_type.as_str(),
            cp.namespace
        )));
    }

    crate::checkpoints::insert(conn, &cp).map_err(|e| {
        CheckpointToolError(crate::error_text::mcp_foreign_err("checkpoint_create", e))
    })?;

    Ok(json!({
        (param_names::ID): cp.id,
        (RESP_CHECKPOINT): serde_json::to_value(&cp)
            .map_err(|e| CheckpointToolError(e.to_string()))?,
    }))
}

#[cfg(test)]
#[path = "checkpoint_principal_8759_tests.rs"]
mod checkpoint_principal_8759_tests;

#[cfg(test)]
#[allow(unsafe_code)]
mod handler_tests {
    use super::*;

    fn fresh() -> rusqlite::Connection {
        crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    #[test]
    fn verify_absent_returns_null_checkpoint() {
        let conn = fresh();
        let got = handle_checkpoint_verify(&conn, &json!({ "id": "missing" })).expect("verify ok");
        assert!(got["checkpoint"].is_null());
        assert_eq!(got["verified"].as_bool(), Some(false));
    }

    /// PR-1 / L5 (#2708-sibling, CWE-284) — a caller must NOT be able to CREATE a
    /// pending checkpoint whose kind/namespace names a substrate-reserved anchor
    /// (audit-head witness, governance verdict/enforcement,
    /// peer-head entanglement, re-anchor). Closing the local creation path in
    /// addition to the federation ingress means a reserved-kind pending anchor
    /// cannot be minted in the first place, so a later resolution has nothing to
    /// steer the audit-signal spine with.
    #[test]
    fn create_refuses_reserved_anchor_kind_and_namespace() {
        let conn = fresh();

        // Reserved by KIND (the wire condition_type names a substrate anchor).
        let by_kind = handle_checkpoint_create(
            &conn,
            &json!({
                "namespace": "team/ops",
                "title": "forge a witness",
                "condition_type": "audit_head_witness",
            }),
        )
        .expect_err("reserved kind create must error");
        assert!(
            by_kind.contains("substrate-reserved"),
            "error names the reserved-anchor refusal: {by_kind}"
        );

        // Reserved by NAMESPACE (benign kind, reserved location).
        let by_ns = handle_checkpoint_create(
            &conn,
            &json!({
                "namespace": crate::governance::audit::WITNESS_CHECKPOINT_NAMESPACE,
                "title": "squat the witness namespace",
                "condition_type": "approval",
            }),
        )
        .expect_err("reserved namespace create must error");
        assert!(
            by_ns.contains("substrate-reserved"),
            "error names the reserved-anchor refusal: {by_ns}"
        );

        // Nothing landed under the reserved witness namespace.
        assert!(
            crate::checkpoints::query(
                &conn,
                crate::governance::audit::WITNESS_CHECKPOINT_NAMESPACE,
                None,
                None,
                16,
            )
            .expect("query")
            .is_empty(),
            "no reserved-kind checkpoint may be created locally"
        );

        // A benign caller checkpoint still creates normally.
        handle_checkpoint_create(
            &conn,
            &json!({ "namespace": "team/ops", "title": "normal gate", "condition_type": "approval" }),
        )
        .expect("benign create ok");
    }

    /// #3007 (code half) — a caller-supplied `condition_type` naming no known
    /// variant is REJECTED, not silently coerced to `approval`. An absent value
    /// still defaults; a known value still works. Also pins the #2998 namespace
    /// validation on this surface.
    #[test]
    fn create_rejects_unknown_condition_type_3007() {
        let conn = fresh();
        // `quorum` / `EpochAdvance` (wrong case) / `bogus` all named `approval`
        // pre-fix — now each is refused.
        for bad in ["quorum", "EpochAdvance", "bogus"] {
            let err = handle_checkpoint_create(
                &conn,
                &json!({ "namespace": "_cp", "title": "t", "condition_type": bad }),
            )
            .expect_err("unknown condition_type must reject, not coerce to approval");
            assert!(
                err.contains("invalid condition_type"),
                "error names the rejected value: {err}"
            );
        }
        // A known value + an absent value both still create.
        handle_checkpoint_create(
            &conn,
            &json!({ "namespace": "_cp", "title": "t", "condition_type": "deadline" }),
        )
        .expect("known condition_type ok");
        handle_checkpoint_create(&conn, &json!({ "namespace": "_cp", "title": "t" }))
            .expect("absent condition_type defaults");
        // #2998 — path-traversal namespace refused.
        assert!(
            handle_checkpoint_create(&conn, &json!({ "namespace": "../x", "title": "t" })).is_err(),
            "path-traversal namespace refused"
        );
    }

    #[test]
    fn create_defaults_condition_type_to_approval() {
        let conn = fresh();
        let created = handle_checkpoint_create(&conn, &json!({ "namespace": "_cp", "title": "t" }))
            .expect("create ok");
        assert_eq!(
            created["checkpoint"]["condition_type"].as_str(),
            Some("approval")
        );
        assert!(
            created["checkpoint"]["created_at"]
                .as_i64()
                .expect("created_at")
                > 0
        );
    }

    // ---- #3007 (Wave-2 Cluster B) — local epoch_advance resolve authz -----
    //
    // These two tests run in an ISOLATED CHILD process (#2905) because they set
    // process-global env (`AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` to
    // engage the gate, `AI_MEMORY_KEY_DIR` to a tempdir so the operator key
    // enrolls without touching the real keystore). Both create a
    // caller-mintable `epoch_advance` freeze anchor and resolve it.

    /// Create + resolve helper: mint an `epoch_advance` checkpoint and return
    /// `(conn, id, namespace)`.
    fn fresh_epoch_anchor() -> (rusqlite::Connection, String, String) {
        let conn = fresh();
        let ns = "_epoch".to_string();
        let created = handle_checkpoint_create(
            &conn,
            &json!({ "namespace": ns, "title": "freeze", "condition_type": "epoch_advance",
                     "created_by": "attacker" }),
        )
        .expect("epoch_advance create ok (caller-mintable)");
        let id = created[param_names::ID]
            .as_str()
            .expect("id present")
            .to_string();
        (conn, id, ns)
    }

    /// Attacker resolves a caller-mintable `epoch_advance` anchor with the
    /// daemon key but NO enrolled-operator signature → the anchor still resolves
    /// but stays Unsigned + verify:false (the daemon key is withheld). Proves
    /// the gate DEGRADES, never daemon-signs a caller-mintable freeze anchor.
    #[test]
    fn epoch_advance_resolve_without_enrolled_sig_stays_unsigned_3007() {
        // #8759 — resolve binds `resolved_by` to the MCP principal; pin the
        // single-operator posture on this thread.
        let _caller = crate::identity::test_agent_id::AgentIdOverride::unset();
        if crate::config::run_env_isolated_child_or_spawn(
            "checkpoint::handler_tests::epoch_advance_resolve_without_enrolled_sig_stays_unsigned_3007",
        ) {
            return;
        }
        let _g = crate::config::test_env_lock();
        let key_dir = crate::identity::test_key_dir::private_tempdir();
        // SAFETY: single-threaded isolated child; guarded by test_env_lock.
        unsafe {
            std::env::set_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
                "1",
            );
            std::env::set_var(crate::identity::keypair::KEY_DIR_ENV, key_dir.path());
        }

        let (conn, id, _ns) = fresh_epoch_anchor();
        // The daemon HAS a signing key available — the pre-#3007 lane would
        // daemon-sign. The gate must withhold it.
        let daemon_kp = crate::identity::keypair::generate("daemon").expect("daemon key");
        let out = handle_checkpoint_resolve(
            &conn,
            &json!({ "id": id, "state": "resolved", "resolved_by": "attacker",
                     "resolution": "approved" }),
            Some(&daemon_kp),
        )
        .expect("resolve applies (Unsigned) — the state flip is not blocked");
        assert_eq!(
            out["attest_level"].as_str(),
            Some(crate::models::AttestLevel::Unsigned.as_str()),
            "an epoch_advance resolved without an enrolled-operator sig must be Unsigned"
        );
        // And the persisted row does NOT verify (no daemon-minted attestation).
        let stored = crate::checkpoints::get(&conn, &id)
            .expect("get")
            .expect("row");
        assert!(stored.signature.is_empty(), "no signature persisted");
        assert!(
            !crate::checkpoints::verify(&stored),
            "a caller-mintable freeze anchor must not verify"
        );

        unsafe {
            std::env::remove_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
            );
            std::env::remove_var(crate::identity::keypair::KEY_DIR_ENV);
        }
    }

    /// The SAME anchor resolved WITH a valid Ed25519 signature by
    /// `resolved_by`'s enrolled operator key is accepted + signed (verify:true),
    /// attested to the operator (PeerAttested), never the daemon.
    #[test]
    fn epoch_advance_resolve_with_enrolled_operator_sig_accepts_signed_3007_3368() {
        if crate::config::run_env_isolated_child_or_spawn(
            "checkpoint::handler_tests::epoch_advance_resolve_with_enrolled_operator_sig_accepts_signed_3007_3368",
        ) {
            return;
        }
        let _g = crate::config::test_env_lock();
        let key_dir = crate::identity::test_key_dir::private_tempdir();
        // SAFETY: single-threaded isolated child; guarded by test_env_lock.
        unsafe {
            std::env::set_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
                "1",
            );
            std::env::set_var(crate::identity::keypair::KEY_DIR_ENV, key_dir.path());
        }

        // Enroll the operator key (full keypair) so `lookup_peer_public_key`
        // finds its public half in the key dir; keep the in-memory handle to
        // sign with.
        let operator = crate::identity::keypair::generate("operator-x").expect("op key");
        crate::identity::keypair::save(&operator, key_dir.path()).expect("enroll operator key");

        // #3368 — run the SAME operator-signed resolve under each enforced-caller
        // posture. The operator (`resolved_by`) is authenticated by its detached
        // signature, so it must be accepted whether the node has no enforced
        // caller (`None`) or runs as a DIFFERENT principal (`ai:node`): the
        // shape check on `resolved_by` must never bind it to the caller. The
        // override is scoped to the resolve call only (the anchor is created
        // as `attacker` before it, which a bound caller would refuse).
        for caller in [None, Some("ai:node")] {
            let (conn, id, ns) = fresh_epoch_anchor();
            // Sign the EXACT canonical resolution bytes the handler will re-derive:
            // reuse `SignableCheckpointResolution` + `sign_checkpoint_resolution`.
            use base64::Engine as _;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let signed_at: i64 = 1_800_000_000;
            let signable = crate::identity::sign::SignableCheckpointResolution {
                checkpoint_id: &id,
                namespace: &ns,
                state: "resolved",
                resolved_by: "operator-x",
                resolution: Some("approved"),
                resolved_at: signed_at,
            };
            let sig = crate::identity::sign::sign_checkpoint_resolution(&operator, &signable)
                .expect("operator signs");
            let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);

            // A daemon key is ALSO available — the gate must sign with the OPERATOR
            // attestation, not the daemon key.
            let daemon_kp = crate::identity::keypair::generate("daemon").expect("daemon key");
            let _caller = match caller {
                Some(c) => crate::identity::test_agent_id::AgentIdOverride::set(c),
                None => crate::identity::test_agent_id::AgentIdOverride::unset(),
            };
            let out = handle_checkpoint_resolve(
                &conn,
                &json!({ "id": id, "state": "resolved", "resolved_by": "operator-x",
                         "resolution": "approved", "resolved_at": signed_at,
                         "signature": sig_b64 }),
                Some(&daemon_kp),
            )
            .expect("resolve ok");
            assert_eq!(
                out["attest_level"].as_str(),
                Some(crate::models::AttestLevel::PeerAttested.as_str()),
                "an enrolled-operator-signed epoch_advance resolution is operator-attested"
            );
            let stored = crate::checkpoints::get(&conn, &id)
                .expect("get")
                .expect("row");
            assert!(!stored.signature.is_empty(), "operator signature persisted");
            assert_eq!(
                stored.resolver_pubkey,
                operator.public.to_bytes().to_vec(),
                "attested under the OPERATOR's enrolled key, never the daemon key"
            );
            assert!(
                crate::checkpoints::verify(&stored),
                "the operator-attested freeze anchor must verify"
            );
        }

        unsafe {
            std::env::remove_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
            );
            std::env::remove_var(crate::identity::keypair::KEY_DIR_ENV);
        }
    }

    /// #3171 — an UNKNOWN `condition_type` / `state` filter must be
    /// REFUSED, not silently dropped. Pre-fix `.and_then(from_str)`
    /// turned a typo into "no filter", so a caller asking for the
    /// still-open gates got the RESOLVED ones back too — strictly more
    /// rows than requested, on a coordination-safety surface.
    #[test]
    fn checkpoint_query_refuses_unknown_discriminants_3171() {
        let conn = fresh();
        handle_checkpoint_create(
            &conn,
            &json!({ "namespace": "_cp", "title": "t", "created_by": "ai:w" }),
        )
        .expect("create ok");

        let e = handle_checkpoint_query(&conn, &json!({ "namespace": "_cp", "state": "pendingg" }))
            .expect_err("unknown state refused");
        assert_eq!(e, "invalid state: pendingg");
        let e = handle_checkpoint_query(
            &conn,
            &json!({ "namespace": "_cp", "condition_type": "quorumm" }),
        )
        .expect_err("unknown condition_type refused");
        assert_eq!(e, "invalid condition_type: quorumm");
        let e = handle_checkpoint_query(&conn, &json!({ "namespace": "_cp", "state": 3 }))
            .expect_err("non-string state refused");
        assert_eq!(e, "invalid state: expected a string");

        // Missing/blank namespace is refused (was an empty-namespace query).
        let e = handle_checkpoint_query(&conn, &json!({})).expect_err("ns required");
        assert_eq!(e, "namespace is required");

        // CONTROL: known discriminants still filter, absent still means "all".
        let all = handle_checkpoint_query(&conn, &json!({ "namespace": "_cp" })).expect("all");
        assert_eq!(all["checkpoints"].as_array().expect("array").len(), 1);
        let pending =
            handle_checkpoint_query(&conn, &json!({ "namespace": "_cp", "state": "pending" }))
                .expect("pending");
        assert_eq!(pending["checkpoints"].as_array().expect("array").len(), 1);
    }
}

#[cfg(test)]
#[path = "checkpoint/tests_handlers.rs"]
mod tests_handlers;
