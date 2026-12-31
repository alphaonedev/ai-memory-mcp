// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic coordination, checkpoint, and routine workflow DTOs and
//! pure classifiers (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies; re-exported from `crate::actions`,
//! `crate::checkpoints`, and `crate::routines` so existing callers compile
//! unchanged during Phase 3A.

use sha2::{Digest, Sha256};

use crate::identity::keypair::AgentKeypair;
use crate::identity::sign::{
    SignableCheckpointResolution, SignableCheckpointResolutionV2, SignableRoutineFreeze,
    SignableSignal, SignableSignalV2, checkpoint_condition_sha256, sign_checkpoint_resolution_v2,
    sign_routine_freeze, sign_signal_v2, signal_reference_ids_sha256,
};
use crate::identity::verify::verify_signal_v2_or_v1;
use crate::models::{
    Action, ActionState, Checkpoint, ConditionType, ConfidenceSource, EdgeType, LifecycleState,
    Memory, PendingAction, Routine, Signal, Tier, field_names,
};
use crate::sal_reflect::ReflectInput;
use crate::sal_types::{ExecuteArm, StorageError};

// ---- Actions CAS / remote transition ---------------------------------------

/// Outcome of a compare-and-swap action transition (#1718 H1).
#[derive(Debug, Clone)]
pub enum CasOutcome {
    NotFound,
    StateMismatch { current: ActionState },
    Illegal { from: ActionState, to: ActionState },
    Applied(Action),
}

/// Exact length of a federated transition's operation nonce (#4024 / F3).
pub const OP_NONCE_LEN: usize = 16;

/// #4024 — the signed operation identity (`ActionTransitionOp.nonce`) of a
/// federated action transition, guaranteed EXACTLY [`OP_NONCE_LEN`] bytes by
/// construction (ERRORS-09). Anything else (empty, short, oversized) cannot be
/// built, so it can never be recorded.
///
/// **Verified-only contract (F2, 5-agent vote 4d3ea1c5 / decision f41cf98b):**
/// an `OpNonce` is constructed ONLY on the receive path's VERIFIED arm
/// (`TransitionAuthz::Accept`: the signature verified against the actor's
/// enrolled key). An op admitted without verification (an unsigned op, or one
/// from an unenrolled actor, under the rollout hatch
/// `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG=0`) takes the plain CAS and records NO
/// identity - so an unauthenticated, sender-chosen nonce can never pre-empt the
/// real actor's later signed op. Replay protection (#1805) therefore covers
/// VERIFIED ops only.
#[derive(Debug, Clone, Copy)]
pub struct OpNonce<'a>(&'a [u8]);

impl<'a> OpNonce<'a> {
    /// `None` unless `bytes` is exactly [`OP_NONCE_LEN`] bytes.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        (bytes.len() == OP_NONCE_LEN).then_some(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

/// Signer component of the transition identity key (#4024 v3d).
#[must_use]
pub fn identity_signer(claimed_by: Option<&str>) -> &str {
    claimed_by.unwrap_or("")
}

/// SHA-256 of the canonical signed transition bytes (#4024 / F1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpDigest([u8; 32]);

impl OpDigest {
    /// Digest of `t`'s canonical signed bytes.
    ///
    /// # Errors
    ///
    /// Returns any canonical CBOR encoding error.
    pub fn of(t: &crate::identity::sign::SignableTransition<'_>) -> anyhow::Result<Self> {
        use sha2::{Digest, Sha256};
        let bytes = crate::identity::sign::canonical_cbor_transition(t)?;
        Ok(Self(Sha256::digest(&bytes).into()))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// One inbound federated transition applied under its operation identity (#4024).
#[derive(Debug, Clone, Copy)]
pub struct RemoteTransition<'a> {
    pub action_id: &'a str,
    pub from: ActionState,
    pub to: ActionState,
    pub claimed_by: Option<&'a str>,
    pub now: i64,
    pub nonce: OpNonce<'a>,
    pub digest: OpDigest,
}

/// Outcome of `transition_cas_once` (#4024).
#[derive(Debug, Clone)]
pub enum RemoteCasOutcome {
    Fresh(CasOutcome),
    AlreadyApplied,
    IdentityConflict,
}

/// Shared SQL WHERE-tail identifying frontier actions for `ns_placeholder`.
#[must_use]
pub fn frontier_where_tail_with(ns_placeholder: &str) -> String {
    format!(
        "a.namespace = {ns_placeholder} AND a.state = '{pending}' \
           AND NOT EXISTS ( \
             SELECT 1 FROM action_edges e JOIN actions b ON b.id = e.to_action \
             WHERE e.from_action = a.id \
               AND e.edge_type IN ('{requires}', '{gated_by}') \
               AND b.state <> '{done}') \
           AND NOT EXISTS ( \
             SELECT 1 FROM action_edges e JOIN actions b ON b.id = e.from_action \
             WHERE e.to_action = a.id AND e.edge_type = '{blocks}' \
               AND b.state NOT IN ('{done}', '{failed}', '{abandoned}')) \
           AND NOT EXISTS ( \
             SELECT 1 FROM action_edges e JOIN actions b ON b.id = e.from_action \
             WHERE e.to_action = a.id AND e.edge_type = '{unlocks}' \
               AND b.state <> '{done}')",
        ns_placeholder = ns_placeholder,
        pending = ActionState::Pending.as_str(),
        requires = EdgeType::Requires.as_str(),
        gated_by = EdgeType::GatedBy.as_str(),
        blocks = EdgeType::Blocks.as_str(),
        unlocks = EdgeType::Unlocks.as_str(),
        done = ActionState::Done.as_str(),
        failed = ActionState::Failed.as_str(),
        abandoned = ActionState::Abandoned.as_str(),
    )
}

// ---- Checkpoints -----------------------------------------------------------

/// Outcome of a local checkpoint resolve attempt (#2995).
#[derive(Debug, Clone)]
pub enum ResolveOutcome {
    Resolved(Box<Checkpoint>),
    NotFound,
    Conflict(Box<Checkpoint>),
}

/// Disposition of an inbound checkpoint resolution under first-resolution-wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundResolutionOutcome {
    Applied,
    Noop,
    Conflict,
    RefusedReservedKind,
}

fn resolutions_match(local: &Checkpoint, incoming: &Checkpoint) -> bool {
    local.state == incoming.state
        && local.resolved_by == incoming.resolved_by
        && local.resolution == incoming.resolution
}

fn hash_len_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        None => hasher.update([0u8]),
        Some(s) => {
            hasher.update([1u8]);
            hash_len_bytes(hasher, s.as_bytes());
        }
    }
}

/// `#10830` (`DIST-P1-4`) — deterministic presence-tagged, length-prefixed
/// digest for commutative checkpoint conflict resolution: earliest `resolved_at`
/// wins (`None` sorts last as `i64::MAX`), tie-broken deterministically by
/// `(resolved_by, resolution, state, sha256(canonical fields))` so every node
/// in a federated mesh converges to the EXACT SAME checkpoint verdict regardless
/// of delivery order (eliminating 3-replica divergence under concurrent resolution).
fn checkpoint_resolution_digest(cp: &Checkpoint) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hash_len_bytes(&mut hasher, cp.state.as_str().as_bytes());
    hash_opt_str(&mut hasher, cp.resolved_by.as_deref());
    hash_opt_str(&mut hasher, cp.resolution.as_deref());
    hash_opt_str(&mut hasher, cp.resolution_note.as_deref());
    hash_len_bytes(&mut hasher, &cp.resolver_pubkey);
    hash_len_bytes(&mut hasher, &cp.signature);
    hasher.finalize().into()
}

/// Returns `true` when `incoming` strictly beats `local` in the commutative
/// total order for already-resolved checkpoints (`#10830` `DIST-P1-4`).
#[must_use]
pub fn checkpoint_resolution_beats(incoming: &Checkpoint, local: &Checkpoint) -> bool {
    if resolutions_match(local, incoming) && local.resolved_at == incoming.resolved_at {
        return false;
    }
    let inc_key = (
        incoming.resolved_at.unwrap_or(i64::MAX),
        incoming.resolved_by.as_deref(),
        incoming.resolution.as_deref(),
        incoming.state.as_str(),
        checkpoint_resolution_digest(incoming),
    );
    let loc_key = (
        local.resolved_at.unwrap_or(i64::MAX),
        local.resolved_by.as_deref(),
        local.resolution.as_deref(),
        local.state.as_str(),
        checkpoint_resolution_digest(local),
    );
    inc_key < loc_key
}

/// Disposition comparing an incoming resolution against the locally committed
/// checkpoint (#3075 / #10830 `DIST-P1-4`).
#[must_use]
pub fn classify_against_local(
    local: &Checkpoint,
    incoming: &Checkpoint,
) -> InboundResolutionOutcome {
    if resolutions_match(local, incoming) {
        InboundResolutionOutcome::Noop
    } else {
        InboundResolutionOutcome::Conflict
    }
}

/// `#10830` (`DIST-P1-4`) — outcome of an atomic single-transaction leased
/// action transition (fuses `lease_get` + `authorize_claimed_by` + `action_get`
/// + `action_transition_cas` so a lease cannot expire and be re-acquired
/// between the lease check and the state mutation).
#[derive(Debug, Clone)]
pub enum LeasedTransitionOutcome {
    /// Transition applied atomically; carries `(updated_action, from_state, namespace)`.
    Applied {
        action: crate::models::Action,
        from_state: crate::models::ActionState,
        namespace: String,
    },
    /// Caller is not authorized against the live lease holder (HTTP 403).
    LeaseUnauthorized(String),
    /// Action does not exist (HTTP 404).
    NotFound,
    /// Transition edge is illegal from the locked current state (HTTP 409).
    Illegal {
        from: crate::models::ActionState,
        to: crate::models::ActionState,
    },
}

/// `#10830` (`DIST-P1-4`) — one action requeued `claimed -> pending` by a
/// lease-expiry sweep (`#2419`), carrying `(action_id, namespace)` so the
/// caller can broadcast a signed `ActionTransitionOp` to federation peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequeuedLeaseAction {
    pub action_id: String,
    pub namespace: String,
}

// ---- Checkpoint, routine, and signal Ed25519 signing/verify helpers --------

/// Build the canonical [`SignableCheckpointResolution`] view of `cp`.
#[must_use]
pub(crate) fn resolution_signable(cp: &Checkpoint) -> SignableCheckpointResolution<'_> {
    SignableCheckpointResolution {
        checkpoint_id: &cp.id,
        namespace: &cp.namespace,
        state: cp.state.as_str(),
        resolved_by: cp.resolved_by.as_deref().unwrap_or(""),
        resolution: cp.resolution.as_deref(),
        resolved_at: cp.resolved_at.unwrap_or(0),
    }
}

/// Sign `cp`'s resolution in place with `keypair`'s private key using
/// `SignableCheckpointResolutionV2` (`#10830` `S3-P2-2`).
///
/// # Errors
///
/// Returns the [`sign_checkpoint_resolution_v2`] error when `keypair` cannot sign
/// or CBOR encoding fails.
pub fn sign_resolution_into(cp: &mut Checkpoint, keypair: &AgentKeypair) -> anyhow::Result<()> {
    let cond_hash = checkpoint_condition_sha256(&cp.condition);
    let signable = SignableCheckpointResolutionV2 {
        v1: resolution_signable(cp),
        condition_sha256: &cond_hash,
        resolution_note: cp.resolution_note.as_deref(),
    };
    let sig = sign_checkpoint_resolution_v2(keypair, &signable)?;
    cp.signature = sig;
    cp.resolver_pubkey = keypair.public.to_bytes().to_vec();
    Ok(())
}

/// Whether the auto-supplied daemon signing key must be withheld for `cp` (#3007).
#[must_use]
pub fn withhold_daemon_signature(cp: &Checkpoint) -> bool {
    cp.condition_type == ConditionType::EpochAdvance
        && (crate::security_profile::is_asi_hard()
            || crate::enterprise_federation_posture::enterprise_federation_posture_required())
}

/// SHA-256 over a JSON value's canonical string's UTF-8 bytes. Bounds the
/// signed FREEZE-ATTESTATION payload to 32 bytes per hashed field regardless of
/// template / parameter length — the same bound [`crate::signals`] uses for the
/// signal body hash.
pub fn json_sha256(v: &serde_json::Value) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(v.to_string().as_bytes());
    hasher.finalize().into()
}

pub fn freeze_signable<'a>(
    r: &'a Routine,
    template_hash: &'a [u8; 32],
    parameters_hash: &'a [u8; 32],
) -> SignableRoutineFreeze<'a> {
    SignableRoutineFreeze {
        routine_id: &r.id,
        namespace: &r.namespace,
        name: &r.name,
        template_sha256: template_hash,
        parameters_sha256: parameters_hash,
        frozen_at: r.frozen_at.unwrap_or(0),
    }
}

/// Sign `r`'s freeze in place with `keypair`'s private key.
///
/// # Errors
///
/// Returns the [`sign_routine_freeze`] error when `keypair` cannot sign or CBOR
/// encoding fails.
pub fn sign_freeze_into(r: &mut Routine, keypair: &AgentKeypair) -> anyhow::Result<()> {
    let template_hash = json_sha256(&r.template);
    let parameters_hash = json_sha256(&r.parameters);
    let sig = sign_routine_freeze(
        keypair,
        &freeze_signable(r, &template_hash, &parameters_hash),
    )?;
    r.signature = sig;
    r.signer_pubkey = keypair.public.to_bytes().to_vec();
    Ok(())
}

pub fn signal_body_sha256(signal: &Signal) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(signal.body.to_string().as_bytes());
    hasher.finalize().into()
}

pub fn signal_signable<'a>(signal: &'a Signal, body_hash: &'a [u8; 32]) -> SignableSignal<'a> {
    SignableSignal {
        id: &signal.id,
        namespace: &signal.namespace,
        from_agent: &signal.from_agent,
        to_agent: signal.to_agent.as_deref(),
        subject: &signal.subject,
        body_sha256: body_hash,
        signal_type: signal.signal_type.as_str(),
        in_reply_to: signal.in_reply_to.as_deref(),
        correlation_id: signal.correlation_id.as_deref(),
        created_at: signal.created_at,
    }
}

pub fn signal_signable_v2<'a>(
    signal: &'a Signal,
    body_hash: &'a [u8; 32],
    reference_ids_hash: &'a [u8; 32],
) -> SignableSignalV2<'a> {
    SignableSignalV2 {
        v1: signal_signable(signal, body_hash),
        reference_ids_sha256: reference_ids_hash,
        expires_at: signal.expires_at,
    }
}

/// Sign `signal` in place with `keypair`'s private key using `SignableSignalV2`
/// (`#10830` `S3-P2-2`, committing `reference_ids` and `expires_at`).
///
/// # Errors
///
/// Returns the [`sign_signal_v2`] error when `keypair` cannot sign or CBOR
/// encoding fails.
pub fn sign_into(signal: &mut Signal, keypair: &AgentKeypair) -> anyhow::Result<()> {
    let body_hash = signal_body_sha256(signal);
    let refs_hash = signal_reference_ids_sha256(&signal.reference_ids);
    let sig = sign_signal_v2(keypair, &signal_signable_v2(signal, &body_hash, &refs_hash))?;
    signal.signature = sig;
    signal.sender_pubkey = keypair.public.to_bytes().to_vec();
    Ok(())
}

/// Verify a signal's Ed25519 signature against its embedded `sender_pubkey`
/// (accepts v2 first, with legacy v1 fallback).
#[must_use]
pub fn verify_signal_embedded(signal: &Signal) -> bool {
    if signal.signature.is_empty() || signal.sender_pubkey.is_empty() {
        return false;
    }
    let body_hash = signal_body_sha256(signal);
    let refs_hash = signal_reference_ids_sha256(&signal.reference_ids);
    verify_signal_v2_or_v1(
        &signal_signable_v2(signal, &body_hash, &refs_hash),
        &signal.signature,
        &signal.sender_pubkey,
    )
}

// ---- Pending actions, promotion, and link-permission pure helpers ----------

/// Execute arm and target memory id governed by the owner rule (#8577).
#[must_use]
pub fn execute_arm_target(pa: &PendingAction) -> Option<(ExecuteArm, &str)> {
    let mid = pa.memory_id.as_deref()?;
    match pa.action_type.as_str() {
        "delete" => Some((ExecuteArm::Delete, mid)),
        "promote" if pa.payload.get(field_names::TO_NAMESPACE).is_none() => {
            Some((ExecuteArm::TierBump, mid))
        }
        _ => None,
    }
}

/// Ensure neither `payload.agent_id` nor `payload.metadata.agent_id` contradicts
/// `pa.requested_by` (#3175 / #10408).
///
/// # Errors
///
/// [`StorageError::ApproverLaundering`] when a claimed id disagrees with the requester.
pub fn verify_payload_agent_id(pa: &PendingAction) -> anyhow::Result<()> {
    if let Some(claimed) = pa
        .payload
        .get("agent_id")
        .and_then(serde_json::Value::as_str)
        && claimed != pa.requested_by
    {
        return Err(anyhow::Error::new(StorageError::ApproverLaundering {
            pending_id: pa.id.clone(),
            claimed: claimed.to_string(),
            requester: pa.requested_by.clone(),
        }));
    }
    if let Some(meta_agent) = pa
        .payload
        .get("metadata")
        .and_then(|m| m.get(crate::models::vocab::META_KEY_AGENT_ID))
        && !meta_agent.is_null()
        && meta_agent.as_str() != Some(pa.requested_by.as_str())
    {
        return Err(anyhow::Error::new(StorageError::ApproverLaundering {
            pending_id: pa.id.clone(),
            claimed: meta_agent
                .as_str()
                .map_or_else(|| meta_agent.to_string(), str::to_owned),
            requester: pa.requested_by.clone(),
        }));
    }
    Ok(())
}

/// Prepare a pending `store` memory payload before insertion across both backends.
///
/// # Errors
///
/// [`StorageError::InvalidArgument`] on non-object metadata or a signed payload
/// without a valid RFC 3339 `created_at`.
pub fn prepare_pending_store_memory(mem: &mut Memory, requested_by: &str) -> anyhow::Result<bool> {
    if mem.metadata.is_null() {
        mem.metadata = serde_json::json!({});
    }
    let Some(obj) = mem.metadata.as_object_mut() else {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: "invalid store payload: metadata must be a JSON object".into(),
        }));
    };
    obj.insert(
        crate::models::vocab::META_KEY_AGENT_ID.to_string(),
        serde_json::Value::String(requested_by.to_string()),
    );
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let has_signed_attestation = obj.get(field_names::ATTEST_LEVEL).and_then(|v| v.as_str())
        == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str());
    if !has_signed_attestation {
        obj.remove(field_names::ATTEST_LEVEL);
        obj.remove(field_names::WRITE_SIGNATURE);
    }
    mem.id = uuid::Uuid::new_v4().to_string();
    if has_signed_attestation {
        if mem.created_at.trim().is_empty()
            || chrono::DateTime::parse_from_rfc3339(&mem.created_at).is_err()
        {
            return Err(anyhow::Error::new(StorageError::InvalidArgument {
                reason: "invalid store payload: signed memory missing valid created_at".into(),
            }));
        }
    } else {
        mem.created_at.clone_from(&now);
    }
    mem.updated_at = now;
    mem.access_count = 0;
    Ok(has_signed_attestation)
}

/// Convert an approved `reflect` pending action payload into a [`ReflectInput`].
///
/// # Errors
///
/// [`StorageError::InvalidArgument`] when required fields are missing or `tier`
/// is unrecognised.
pub fn reflect_input_from_pending(pa: &PendingAction) -> anyhow::Result<ReflectInput> {
    let payload = &pa.payload;
    let source_ids: Vec<String> = payload
        .get(field_names::SOURCE_IDS)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if source_ids.is_empty() {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: "invalid reflect payload: source_ids missing or empty".to_string(),
        }));
    }
    let title = payload
        .get("title")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            anyhow::Error::new(StorageError::InvalidArgument {
                reason: "invalid reflect payload: title missing".to_string(),
            })
        })?
        .to_string();
    let content = payload
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            anyhow::Error::new(StorageError::InvalidArgument {
                reason: "invalid reflect payload: content missing".to_string(),
            })
        })?
        .to_string();
    let namespace = payload
        .get("namespace")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| Some(pa.namespace.clone()));
    let tier = match Tier::parse_optional(payload.get("tier").and_then(|v| v.as_str())) {
        Ok(Some(t)) => t,
        Ok(None) => Tier::Mid,
        Err(e) => {
            return Err(anyhow::Error::new(StorageError::InvalidArgument {
                reason: e,
            }));
        }
    };
    let tags: Vec<String> = payload
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let priority = i32::try_from(
        payload
            .get("priority")
            .and_then(|v| v.as_i64())
            .unwrap_or(5),
    )
    .unwrap_or(5);
    let confidence = payload
        .get(field_names::CONFIDENCE)
        .and_then(|v| v.as_f64())
        .unwrap_or(1.0);
    let agent_id = payload
        .get("agent_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| pa.requested_by.clone());
    let mut metadata = payload
        .get("metadata")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    if let Some(obj) = metadata.as_object_mut() {
        obj.remove(field_names::ATTEST_LEVEL);
    }
    Ok(ReflectInput {
        source_ids,
        title,
        content,
        namespace,
        tier,
        tags,
        priority,
        confidence,
        source: crate::validate::DEFAULT_NHI_SOURCE.to_string(),
        agent_id,
        metadata,
    })
}

/// Validate that `to_namespace` is a proper ancestor of `source.namespace`.
///
/// # Errors
///
/// [`StorageError::InvalidArgument`] when empty, equal to self, or not an ancestor.
pub fn validate_promotion_target(source: &Memory, to_namespace: &str) -> anyhow::Result<()> {
    if to_namespace.is_empty() {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: "to_namespace cannot be empty".to_string(),
        }));
    }
    if to_namespace == source.namespace {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: format!(
                "to_namespace must be a proper ancestor of the memory's namespace (got self: {})",
                source.namespace
            ),
        }));
    }
    let ancestors = crate::models::namespace_ancestors(&source.namespace);
    if !ancestors.iter().any(|a| a == to_namespace) {
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: format!(
                "to_namespace '{to_namespace}' is not an ancestor of '{}' (ancestors: {ancestors:?})",
                source.namespace
            ),
        }));
    }
    Ok(())
}

/// Pure construction of a vertical-promotion clone shared by both backends (#3259).
#[must_use]
pub fn build_promotion_clone(
    source: &Memory,
    to_namespace: &str,
    promoted_by: Option<&str>,
) -> Memory {
    let now = crate::models::write_clock::WriteClock::now().map_or_else(
        |_| crate::models::sal_pure::utc_now_micros().to_rfc3339(),
        crate::models::write_clock::WriteClock::canonical,
    );
    let clone_metadata = {
        let mut meta = source.metadata.clone();
        crate::identity::attest::reset_for_reowned_row(
            &mut meta,
            promoted_by.filter(|a| !a.is_empty()),
            &crate::identity::attest::ReownProvenance {
                kind: crate::identity::attest::ReownKind::Promote,
                source_id: &source.id,
                source_owner: source
                    .metadata
                    .get(crate::models::vocab::META_KEY_AGENT_ID)
                    .and_then(serde_json::Value::as_str),
            },
        );
        if let Some(obj) = meta.as_object_mut() {
            obj.insert(
                "promoted_from_namespace".to_string(),
                serde_json::Value::String(source.namespace.clone()),
            );
            obj.insert(
                "promoted_at".to_string(),
                serde_json::Value::String(now.clone()),
            );
        }
        meta
    };
    Memory {
        cid: None,
        valid_from: source.valid_from.clone(),
        valid_until: source.valid_until.clone(),
        id: uuid::Uuid::new_v4().to_string(),
        tier: source.tier.clone(),
        namespace: to_namespace.to_string(),
        title: source.title.clone(),
        content: source.content.clone(),
        tags: source.tags.clone(),
        priority: source.priority,
        confidence: source.confidence,
        source: source.source.clone(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: source.expires_at.clone(),
        metadata: clone_metadata,
        reflection_depth: source.reflection_depth,
        memory_kind: source.memory_kind,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

/// Evaluate K9 permission pipeline for a `memory_link` write.
///
/// # Errors
///
/// [`StorageError::LinkPermissionDenied`] on `Deny` or `Ask`.
pub fn evaluate_link_permission(
    link_ns: &str,
    source_id: &str,
    target_id: &str,
    relation: &str,
    agent_id: &str,
) -> Result<(), StorageError> {
    use crate::permissions::{Decision, Op, PermissionContext};
    let ctx = PermissionContext {
        op: Op::MemoryLink,
        namespace: link_ns.to_string(),
        agent_id: agent_id.to_string(),
        payload: serde_json::json!({
            "source_id": source_id,
            "target_id": target_id,
            "relation": relation,
        }),
    };
    match crate::governance::Permissions::evaluate_outcomes(&ctx, &[]) {
        Decision::Allow | Decision::Modify(_) => Ok(()),
        Decision::Deny(reason) => Err(StorageError::LinkPermissionDenied { reason }),
        Decision::Ask(prompt) => Err(StorageError::LinkPermissionDenied {
            reason: format!("ask deferred to storage layer ({prompt})"),
        }),
    }
}

/// `#3009` / `#3360` / `#8759` / `#10830` (`DIST-P1-4`) — backend-shared
/// authorization check binding `claimed_by` to the authenticated principal and
/// any live lease holder inside a single DB transaction.
///
/// # Errors
/// Returns a human-readable refusal message when `claimed_by` is malformed,
/// disagrees with the acting principal, or violates a live lease.
pub fn authorize_claimed_by(
    claimed_by: Option<&str>,
    principal: crate::coordination_guard::ActingPrincipal<'_>,
    lease: Option<&crate::models::Lease>,
    now: i64,
    action_id: &str,
) -> Result<(), String> {
    let live_holder = lease
        .filter(|l| l.expires_at > now)
        .map(|l| l.holder.as_str());
    let Some(claimed_by) = claimed_by else {
        return match live_holder {
            Some(holder) => Err(format!(
                "action {action_id} is held by lease holder '{holder}': a transition on a leased \
                 action must supply claimed_by matching the holder"
            )),
            None => Ok(()),
        };
    };
    crate::validate::validate_agent_id(claimed_by).map_err(|e| e.to_string())?;
    crate::coordination_guard::bind_claimed_identity(
        crate::models::mcp_names::CLAIMED_BY,
        claimed_by,
        principal,
        crate::coordination_guard::TRANSITION_ACTION_OP,
    )?;
    if let Some(holder) = live_holder
        && holder != claimed_by
    {
        return Err(format!(
            "claimed_by '{claimed_by}' is not the live lease holder '{holder}' on action {action_id}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordination_guard::ActingPrincipal;
    use crate::models::{AuthorityOrigin, Lease, MemoryKind};
    use serde_json::json;

    fn sample_pending(payload: serde_json::Value) -> PendingAction {
        PendingAction {
            id: "pa-1".to_string(),
            action_type: "reflect".to_string(),
            memory_id: None,
            namespace: "team/alpha".to_string(),
            payload,
            requested_by: "ai:requester".to_string(),
            requested_at: "2026-01-01T00:00:00Z".to_string(),
            status: "pending".to_string(),
            decided_by: None,
            decided_at: None,
            approvals: Vec::new(),
            decision_attestation: None,
        }
    }

    fn sample_memory(ns: &str) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            authority_origin: AuthorityOrigin::AgentInference,
            falsifiers: Vec::new(),
            id: "mem-1".to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: "title".to_string(),
            content: "content".to_string(),
            tags: vec!["t1".to_string()],
            priority: 5,
            confidence: 0.8,
            source: "agent".to_string(),
            access_count: 1,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": "ai:requester"}),
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: LifecycleState::Open,
        }
    }

    #[test]
    fn verify_payload_agent_id_and_prepare_pending_store_memory() {
        // Claimed payload.agent_id != requested_by -> ApproverLaundering
        let pa = sample_pending(json!({"agent_id": "ai:other"}));
        let err = verify_payload_agent_id(&pa).expect_err("laundering rejected");
        assert!(matches!(
            err.downcast_ref::<StorageError>(),
            Some(StorageError::ApproverLaundering { .. })
        ));

        // Signed pending store memory with invalid created_at -> InvalidArgument
        let mut signed_mem = sample_memory("team/alpha");
        signed_mem.metadata = json!({
            (field_names::ATTEST_LEVEL): crate::identity::verify::AttestLevel::AgentAttested.as_str()
        });
        signed_mem.created_at = "not-a-timestamp".to_string();
        let err = prepare_pending_store_memory(&mut signed_mem, "ai:requester")
            .expect_err("bad signed created_at");
        assert!(matches!(
            err.downcast_ref::<StorageError>(),
            Some(StorageError::InvalidArgument { .. })
        ));

        // Unsigned memory with null metadata resets metadata and strips attest fields.
        let mut unsigned_mem = sample_memory("team/alpha");
        unsigned_mem.metadata = serde_json::Value::Null;
        let has_sig = prepare_pending_store_memory(&mut unsigned_mem, "ai:requester")
            .expect("unsigned store prepares");
        assert!(!has_sig);
        assert_eq!(unsigned_mem.metadata["agent_id"], json!("ai:requester"));
    }

    #[test]
    fn reflect_input_from_pending_covers_validation_and_defaults() {
        // Empty source_ids
        assert!(reflect_input_from_pending(&sample_pending(json!({}))).is_err());

        // Missing title
        assert!(
            reflect_input_from_pending(&sample_pending(json!({"source_ids": ["m1"]}))).is_err()
        );

        // Missing content
        assert!(
            reflect_input_from_pending(&sample_pending(json!({
                "source_ids": ["m1"],
                "title": "T"
            })))
            .is_err()
        );

        // Invalid tier
        assert!(
            reflect_input_from_pending(&sample_pending(json!({
                "source_ids": ["m1"],
                "title": "T",
                "content": "C",
                "tier": "not-a-tier"
            })))
            .is_err()
        );

        // Defaults namespace, tier (Mid), agent_id, and strips forged attest_level from metadata.
        let ok = reflect_input_from_pending(&sample_pending(json!({
            "source_ids": ["m1", "m2"],
            "title": "Synthesis",
            "content": "Summary",
            "metadata": {
                "attest_level": "agent_attested",
                "custom": 1
            }
        })))
        .expect("valid reflect input");
        assert_eq!(ok.namespace.as_deref(), Some("team/alpha"));
        assert_eq!(ok.tier, Tier::Mid);
        assert_eq!(ok.agent_id, "ai:requester");
        assert!(ok.metadata.get(field_names::ATTEST_LEVEL).is_none());
        assert_eq!(ok.metadata.get("custom"), Some(&json!(1)));
    }

    #[test]
    fn validate_promotion_target_and_build_clone_and_authorize_claimed_by() {
        let src = sample_memory("org/team/sub");
        assert!(validate_promotion_target(&src, "").is_err());
        assert!(validate_promotion_target(&src, "org/team/sub").is_err());
        assert!(validate_promotion_target(&src, "other").is_err());
        assert!(validate_promotion_target(&src, "org/team").is_ok());

        let cloned = build_promotion_clone(&src, "org/team", Some("ai:promoter"));
        assert_eq!(cloned.namespace, "org/team");
        assert_eq!(
            cloned.metadata.get("promoted_from_namespace"),
            Some(&json!("org/team/sub"))
        );
        assert!(cloned.metadata.get("promoted_at").is_some());

        let live_lease = Lease {
            action_id: "act-1".to_string(),
            holder: "ai:holder".to_string(),
            acquired_at: 100,
            expires_at: 200,
            heartbeat_at: 150,
        };
        // Missing claimed_by on a live leased action fails.
        let err = authorize_claimed_by(
            None,
            ActingPrincipal::from_mcp_caller(Some("ai:holder")),
            Some(&live_lease),
            150,
            "act-1",
        )
        .expect_err("leased action requires claimed_by");
        assert!(err.contains("held by lease holder"));

        // Missing claimed_by with expired lease succeeds.
        assert!(
            authorize_claimed_by(
                None,
                ActingPrincipal::from_mcp_caller(Some("ai:holder")),
                Some(&live_lease),
                250,
                "act-1",
            )
            .is_ok()
        );

        // Wrong claimed_by vs live lease holder fails.
        let err = authorize_claimed_by(
            Some("ai:other"),
            ActingPrincipal::from_mcp_caller(Some("ai:other")),
            Some(&live_lease),
            150,
            "act-1",
        )
        .expect_err("non-holder rejected");
        assert!(err.contains("is not the live lease holder"));

        // Matching claimed_by and holder succeeds.
        assert!(
            authorize_claimed_by(
                Some("ai:holder"),
                ActingPrincipal::from_mcp_caller(Some("ai:holder")),
                Some(&live_lease),
                150,
                "act-1",
            )
            .is_ok()
        );
    }
}
