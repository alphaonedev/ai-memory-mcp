// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Role-separated keys (recorder/judge/stopper), audit pubkey resolution, and witness checkpoints.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::constants::{
    DOMAIN_RECORDER, GOVERNANCE_ENFORCEMENT_NAMESPACE, GOVERNANCE_ENFORCEMENT_TITLE,
    GOVERNANCE_VERDICT_NAMESPACE, GOVERNANCE_VERDICT_TITLE, JUDGE_KEY_DIR_ENV, JUDGE_KEY_LABEL,
    JUDGE_KEY_SUBDIR, JUDGE_PUBKEY_ENV, JUDGE_RESOLVED_BY, RECORDER_KEY_DIR_ENV,
    RECORDER_KEY_LABEL, RECORDER_KEY_SUBDIR, RECORDER_PUBKEY_ENV, REQUIRE_ROLE_SEPARATION_ENV,
    ROLE_RESOLUTION_VERSION, STOPPER_KEY_DIR_ENV, STOPPER_KEY_LABEL, STOPPER_KEY_SUBDIR,
    STOPPER_PUBKEY_ENV, STOPPER_RESOLVED_BY, WATERMARK_INTERVAL, WITNESS_CHECKPOINT_NAMESPACE,
    WITNESS_CHECKPOINT_TITLE, WITNESS_RESOLUTION_VERSION, WITNESS_RESOLUTION_VERSION_V2,
    WITNESS_RESOLUTION_VERSION_V3, WITNESS_RESOLVED_BY,
};
use super::forensic_io::env_flag_enabled;
use super::keys::{LAST_WITNESSED_SEQ, signing_key_load_is_absent};

// ===========================================================================
// v0.9.0 G9 (#1826) — three-key Recorder / Judge / Stopper signing-layer
// separation of the three governance roles.
// ===========================================================================
//
// # Capability manifest — what this signing-layer separation IS and IS NOT
//
// Before G9 a SINGLE process-wide daemon key was the entire governance TCB:
// the same key RECORDED the audit row, signed the JUDGE verdict, and
// authorised the STOPPER enforcement. G9 splits those three duties across
// three DISTINCT, separately-enrolled Ed25519 keys so no single key file can
// forge all three roles:
//
// - RECORDER — signs each `signed_events` governance row over the
//   domain-separated preimage `DOMAIN_RECORDER || signing_input_bytes(
//   payload_hash, cause_hash)` ([`try_sign_recorder_payload`]); verified
//   per-row against the enrolled [`RECORDER_PUBKEY_ENV`] pubkey.
// - JUDGE — signs a [`crate::models::ConditionType::GovernanceVerdict`]
//   checkpoint on EVERY governed verdict (allow AND block); K1-pinned to
//   [`JUDGE_PUBKEY_ENV`].
// - STOPPER — signs a [`crate::models::ConditionType::GovernanceEnforcement`]
//   checkpoint on a PreToolUse deny; K1-pinned to [`STOPPER_PUBKEY_ENV`].
//
// WHAT THIS IS: signing-layer separation-of-duties (SoD). It defends against
// theft of a SINGLE role's key FILE — a stolen recorder key cannot forge a
// judge verdict (wrong pin) and a stolen judge key cannot forge a recorder
// row (wrong domain + pin). Additive + opt-in: with NO role keys enrolled the
// substrate is byte-identical to the legacy single-key posture.
//
// WHAT THIS IS NOT (explicit scope disclaimers):
// - NOT a BFT / consensus protocol — there is no quorum, no view-change, no
//   tolerance of a malicious majority.
// - NOT an HSM / secure-enclave integration — keys are Ed25519 files on disk
//   under separate custody dirs, not hardware-sealed.
// - NOT M-of-N threshold signing — each role is a single key, not a
//   k-of-n share set.
// - NOT a `governance.halt` / kill-switch — G9 attests duties, it does not
//   stop the process.
// - INTRA-PROCESS KEY CO-LOCATION: the recorder key is loaded into a
//   process-static [`RECORDER_KEY`] at [`init`], so all three roles' key
//   MATERIAL may be readable by the SAME compromised process. The SoD defends
//   single-key-FILE theft (distinct custody mounts), NOT full process
//   compromise (an attacker who owns the process address space can read every
//   loaded key). Physical custody separation (a read-only witness/role mount)
//   is the operational control for the file-theft threat.
// - The STOPPER signature (`stopperSig`) embedded in the PreToolUse output is
//   ADVISORY / FORENSIC ONLY. The runtime `deny` is produced BEFORE and
//   INDEPENDENT of any stopper signing (a signing failure never suppresses a
//   deny); an UNSIGNED deny is the actual runtime enforcement.

/// v1.0.0 L4 (PR-3) — env carrying the OUT-OF-BAND enrolled AUDIT-daemon PUBLIC
/// key (the daemon audit key's verifying key; url-safe-no-pad base64 of the 32
/// raw bytes). The K1-style pin that lets a verify-only auditor
/// (`ai-memory verify-audit-trail`) verify daemon-signed rows WITHOUT the private
/// signing key in-process, and — folded into `is_clean` via
/// [`crate::signed_events::SignatureCheck`] — makes an unverifiable / stripped /
/// DOWNGRADED row dirty. DELIBERATELY env/flag-only with NO on-disk fallback: a
/// `.pub` beside the `.priv` an attacker who owns the host already controls is
/// not a trust anchor (the witness custody-mistake this control refuses to
/// repeat). Resolve via [`resolve_audit_pubkey`].
pub const AUDIT_PUBKEY_ENV: &str = "AI_MEMORY_AUDIT_PUBKEY";

/// #3354 / #3479 — the ONE spelling of the require-mode limitation, rendered
/// by `verify-audit-trail` beside a signature-coverage FAIL and cited by the
/// `--audit-pubkey` / [`AUDIT_PUBKEY_ENV`] documentation. A customer who ran
/// unsigned and later provisioned a key cannot bring the historical prefix
/// under the pin: provisioning the key does not clear the past, and in
/// v1.0.0 there is no supported in-product remedy (the epoch-seal /
/// re-anchor of an unsigned prefix is #3479, v1.0.1). Require-mode is for
/// chains signed from the beginning — which, since #3354, every fresh store
/// is.
pub const UNSIGNED_PREFIX_LIMITATION: &str = "rows written before this node's signing key \
     existed are unsigned and stay unsigned: provisioning the key does not clear the past, \
     and v1.0.0 has no in-product remedy (epoch-seal / re-anchor is #3479, v1.0.1). The \
     AI_MEMORY_AUDIT_PUBKEY pin is for chains signed from their first row.";

/// v1.0.0 L4 (PR-3) — resolve the out-of-band audit pin from the `--audit-pubkey`
/// CLI flag (highest precedence — the universal CLI-flag-wins ladder; the value
/// is a PUBLIC key, so world-readable argv is not a confidentiality concern) then
/// the [`AUDIT_PUBKEY_ENV`] env var. Returns `Ok(None)` when NEITHER is set (the
/// pin is unenrolled — the default, byte-identical-legacy posture). NO on-disk
/// fallback by design.
///
/// Resolved ONCE in the binary's SYNCHRONOUS pre-runtime phase (`fn main`,
/// alongside `security_profile::enforce_at_boot_pre_runtime`) and threaded as an
/// explicit `Option<&VerifyingKey>` value — never re-published to the process
/// environment via `set_var` (the #2905 env-leak class).
///
/// # Errors
/// The resolved value is set but is not valid url-safe-no-pad base64 of a 32-byte
/// Ed25519 verifying key.
pub fn resolve_audit_pubkey(flag: Option<&str>) -> Result<Option<VerifyingKey>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let raw: Option<String> = match flag {
        Some(f) if !f.trim().is_empty() => Some(f.trim().to_string()),
        _ => std::env::var(AUDIT_PUBKEY_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty()),
    };
    let Some(v) = raw else {
        return Ok(None);
    };
    let bytes = URL_SAFE_NO_PAD.decode(v.as_bytes()).with_context(|| {
        format!("decode {AUDIT_PUBKEY_ENV} / --audit-pubkey (expect url-safe-no-pad base64)")
    })?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        anyhow!(
            "{AUDIT_PUBKEY_ENV} / --audit-pubkey decoded to {} bytes, expected 32",
            bytes.len()
        )
    })?;
    let vk = VerifyingKey::from_bytes(&arr).with_context(|| {
        format!("{AUDIT_PUBKEY_ENV} / --audit-pubkey is not a valid Ed25519 verifying key")
    })?;
    Ok(Some(vk))
}

/// Process-static RECORDER signing key, installed by [`init_audit_signers`] (co-located
/// with the daemon key in `daemon_signer`) so the per-row recorder signature stays off the
/// key-file I/O path. Empty until a recorder key is enrolled (opt-in).
pub(super) static RECORDER_KEY: OnceLock<SigningKey> = OnceLock::new();

/// K2 — `true` when `AI_MEMORY_REQUIRE_ROLE_SEPARATION` is set truthy.
#[must_use]
pub fn require_role_separation_enabled() -> bool {
    env_flag_enabled(REQUIRE_ROLE_SEPARATION_ENV)
}

/// Resolve a role custody directory: the `dir_env` override when set +
/// non-empty, else `<config>/ai-memory/<subdir>/`. Shared by the three role
/// triplets (mirrors [`witness_key_dir`]).
pub(super) fn role_key_dir(dir_env: &str, subdir: &str) -> Result<PathBuf> {
    if let Ok(v) = super::forensic_io::read_env_var(dir_env) {
        if !v.is_empty() {
            let p = PathBuf::from(v);
            #[cfg(any(test, feature = "test-support"))]
            crate::identity::test_key_dir::assert_witness_dir_not_host_default(&p, subdir);
            return Ok(p);
        }
    }
    // #10421 sibling — keep G9 governance role custody dirs off the live host
    // config directory during tests, matching `witness_key_dir`.
    #[cfg(any(test, feature = "test-support"))]
    if let Some(sandbox) = crate::identity::test_key_dir::role_sandbox_for_test_process(subdir) {
        return Ok(sandbox);
    }
    let base = dirs::config_dir()
        .ok_or_else(|| anyhow!("OS did not advertise a config directory for role-key storage"))?;
    Ok(base.join("ai-memory").join(subdir))
}

/// Load a role SIGNING keypair from its custody dir. `Ok(None)` when no key is
/// enrolled or only a public-only key is present. Mirrors
/// [`load_witness_signing_key`].
fn load_role_signing_key(
    dir_env: &str,
    subdir: &str,
    label: &str,
) -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    let dir = role_key_dir(dir_env, subdir)?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load(label, &dir) {
        Ok(kp) if kp.can_sign() => Ok(Some(kp)),
        Ok(_) => Ok(None),
        Err(e) => {
            if !signing_key_load_is_absent(&e) {
                tracing::warn!(label, error = %e, "role signing key present but unloadable");
            }
            Ok(None)
        }
    }
}

/// Load the OUT-OF-BAND enrolled role VERIFYING key (K1 pin). Precedence:
/// `pubkey_env` URL-safe-no-pad base64 (highest), then the `<label>.pub` file
/// in the custody dir. Mirrors [`load_enrolled_witness_pubkey`].
fn load_enrolled_role_pubkey(
    pubkey_env: &str,
    dir_env: &str,
    subdir: &str,
    label: &str,
) -> Result<Option<VerifyingKey>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if let Ok(v) = super::forensic_io::read_env_var(pubkey_env) {
        let v = v.trim();
        if !v.is_empty() {
            let bytes = URL_SAFE_NO_PAD
                .decode(v.as_bytes())
                .with_context(|| format!("decode {pubkey_env} (expect url-safe-no-pad base64)"))?;
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                anyhow!("{pubkey_env} decoded to {} bytes, expected 32", bytes.len())
            })?;
            let vk = VerifyingKey::from_bytes(&arr)
                .with_context(|| format!("{pubkey_env} is not a valid Ed25519 verifying key"))?;
            return Ok(Some(vk));
        }
    }
    let dir = role_key_dir(dir_env, subdir)?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load_public(label, &dir) {
        Ok(public) => Ok(Some(public)),
        Err(_) => Ok(None),
    }
}

/// Load the RECORDER signing keypair. `Ok(None)` when unenrolled (opt-in).
///
/// # Errors
/// The recorder key dir cannot be resolved.
pub fn load_recorder_signing_key() -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    load_role_signing_key(
        RECORDER_KEY_DIR_ENV,
        RECORDER_KEY_SUBDIR,
        RECORDER_KEY_LABEL,
    )
}

/// Load the OUT-OF-BAND enrolled RECORDER verifying key (K1 pin authority).
///
/// # Errors
/// Dir cannot be resolved, or [`RECORDER_PUBKEY_ENV`] is set but not valid.
pub fn load_enrolled_recorder_pubkey() -> Result<Option<VerifyingKey>> {
    load_enrolled_role_pubkey(
        RECORDER_PUBKEY_ENV,
        RECORDER_KEY_DIR_ENV,
        RECORDER_KEY_SUBDIR,
        RECORDER_KEY_LABEL,
    )
}

/// Load the JUDGE signing keypair. `Ok(None)` when unenrolled (opt-in).
///
/// # Errors
/// The judge key dir cannot be resolved.
pub fn load_judge_signing_key() -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    load_role_signing_key(JUDGE_KEY_DIR_ENV, JUDGE_KEY_SUBDIR, JUDGE_KEY_LABEL)
}

/// Load the OUT-OF-BAND enrolled JUDGE verifying key (K1 pin authority).
///
/// # Errors
/// Dir cannot be resolved, or [`JUDGE_PUBKEY_ENV`] is set but not valid.
pub fn load_enrolled_judge_pubkey() -> Result<Option<VerifyingKey>> {
    load_enrolled_role_pubkey(
        JUDGE_PUBKEY_ENV,
        JUDGE_KEY_DIR_ENV,
        JUDGE_KEY_SUBDIR,
        JUDGE_KEY_LABEL,
    )
}

/// Load the STOPPER signing keypair. `Ok(None)` when unenrolled (opt-in).
///
/// # Errors
/// The stopper key dir cannot be resolved.
pub fn load_stopper_signing_key() -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    load_role_signing_key(STOPPER_KEY_DIR_ENV, STOPPER_KEY_SUBDIR, STOPPER_KEY_LABEL)
}

/// Load the OUT-OF-BAND enrolled STOPPER verifying key (K1 pin authority).
///
/// # Errors
/// Dir cannot be resolved, or [`STOPPER_PUBKEY_ENV`] is set but not valid.
pub fn load_enrolled_stopper_pubkey() -> Result<Option<VerifyingKey>> {
    load_enrolled_role_pubkey(
        STOPPER_PUBKEY_ENV,
        STOPPER_KEY_DIR_ENV,
        STOPPER_KEY_SUBDIR,
        STOPPER_KEY_LABEL,
    )
}

/// The domain-separated RECORDER row signing preimage:
/// `DOMAIN_RECORDER || signing_input_bytes(payload_hash, cause_hash)`.
/// C1 — the cause-fold is PRESERVED (a cause-bound row commits to both the
/// payload and the triggering cause). Shared by [`try_sign_recorder_payload`]
/// (signing) and `verify_chain` (verification) so the two never drift.
#[must_use]
pub(crate) fn recorder_signing_preimage(payload_hash: &[u8], cause_hash: Option<&[u8]>) -> Vec<u8> {
    let inner = crate::signed_events::signing_input_bytes(payload_hash, cause_hash);
    let mut out = Vec::with_capacity(DOMAIN_RECORDER.len() + inner.len());
    out.extend_from_slice(DOMAIN_RECORDER);
    out.extend_from_slice(&inner);
    out
}

/// Sign a governance row's `(payload_hash, cause_hash)` with the process-static
/// RECORDER key when one is enrolled. Returns `None` when no recorder key is
/// installed — the caller then falls back to the daemon signer (byte-identical
/// legacy). Mirrors [`crate::governance::daemon_signer::sign`] but over the domain-separated
/// recorder preimage.
#[must_use]
pub fn try_sign_recorder_payload(
    payload_hash: &[u8],
    cause_hash: Option<&[u8]>,
) -> Option<(Vec<u8>, &'static str)> {
    let key = RECORDER_KEY.get()?;
    let preimage = recorder_signing_preimage(payload_hash, cause_hash);
    let sig: Signature = key.sign(&preimage);
    Some((
        sig.to_bytes().to_vec(),
        crate::models::AttestLevel::RecorderSigned.as_str(),
    ))
}

/// `true` when a process-wide RECORDER signing key is installed (tests +
/// diagnostics).
#[must_use]
pub fn recorder_key_installed() -> bool {
    RECORDER_KEY.get().is_some()
}

// --- PASS 2: judge-verdict + stopper-enforcement checkpoint builders --------

/// Lowercase-hex SHA-256 of the canonical action bytes — the JOIN key that
/// binds a judge verdict / stopper enforcement anchor to the action it judged
/// (C4). One definition so both builders + both verify backends agree.
#[must_use]
pub fn action_hash_hex(canonical_action: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(canonical_action);
    crate::signed_events::hex_lower(&h.finalize())
}

/// Versioned JUDGE verdict `resolution` wire shape. Field order = declaration
/// order → deterministic serialisation, so the judge signature commits to a
/// stable byte layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerdictResolutionWire {
    v: i64,
    agent_id: String,
    action_kind: String,
    action_hash: String,
    verdict: String,
    rule_id: String,
    reason: String,
    /// v0.9.0 §25.3 S4 — the live governance policy sequence that
    /// evaluated this verdict (append-only advance count).
    #[serde(default)]
    policy_seq: i64,
    /// v0.9.0 §25.3 S4 — lowercase-hex whole-ruleset policy digest at
    /// verdict time. Binds the verdict to a concrete enabled-rule set.
    #[serde(default)]
    policy_digest_hex: String,
}

/// Versioned STOPPER enforcement `resolution` wire shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnforcementResolutionWire {
    v: i64,
    agent_id: String,
    action_kind: String,
    action_hash: String,
    permission: String,
    rule_id: String,
    reason: String,
    /// v0.9.0 §25.3 S4 — live governance policy sequence at enforcement
    /// time (append-only advance count).
    #[serde(default)]
    policy_seq: i64,
    /// v0.9.0 §25.3 S4 — lowercase-hex whole-ruleset policy digest at
    /// enforcement time.
    #[serde(default)]
    policy_digest_hex: String,
}

/// Build + SIGN a resolved [`crate::models::ConditionType::GovernanceVerdict`]
/// checkpoint binding the judged verdict tuple, signed by the judge `keypair`.
/// Clone of [`build_signed_witness_checkpoint`].
///
/// # Errors
/// Propagates the [`crate::checkpoints::sign_resolution_into`] error.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_verdict_checkpoint(
    agent_id: &str,
    action_kind: &str,
    action_hash: &str,
    verdict: &str,
    rule_id: &str,
    reason: &str,
    policy_seq: i64,
    policy_digest_hex: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    let wire = VerdictResolutionWire {
        v: ROLE_RESOLUTION_VERSION,
        agent_id: agent_id.to_string(),
        action_kind: action_kind.to_string(),
        action_hash: action_hash.to_string(),
        verdict: verdict.to_string(),
        rule_id: rule_id.to_string(),
        reason: reason.to_string(),
        policy_seq,
        policy_digest_hex: policy_digest_hex.to_string(),
    };
    build_signed_role_checkpoint(
        crate::models::ConditionType::GovernanceVerdict,
        GOVERNANCE_VERDICT_NAMESPACE,
        GOVERNANCE_VERDICT_TITLE,
        JUDGE_RESOLVED_BY,
        &serde_json::to_string(&wire).unwrap_or_default(),
        now,
        keypair,
    )
}

/// Build + SIGN a resolved
/// [`crate::models::ConditionType::GovernanceEnforcement`] checkpoint binding
/// the enforcement tuple, signed by the stopper `keypair`. Clone of
/// [`build_signed_witness_checkpoint`].
///
/// # Errors
/// Propagates the [`crate::checkpoints::sign_resolution_into`] error.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_enforcement_checkpoint(
    agent_id: &str,
    action_kind: &str,
    action_hash: &str,
    permission: &str,
    rule_id: &str,
    reason: &str,
    policy_seq: i64,
    policy_digest_hex: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    let wire = EnforcementResolutionWire {
        v: ROLE_RESOLUTION_VERSION,
        agent_id: agent_id.to_string(),
        action_kind: action_kind.to_string(),
        action_hash: action_hash.to_string(),
        permission: permission.to_string(),
        rule_id: rule_id.to_string(),
        reason: reason.to_string(),
        policy_seq,
        policy_digest_hex: policy_digest_hex.to_string(),
    };
    build_signed_role_checkpoint(
        crate::models::ConditionType::GovernanceEnforcement,
        GOVERNANCE_ENFORCEMENT_NAMESPACE,
        GOVERNANCE_ENFORCEMENT_TITLE,
        STOPPER_RESOLVED_BY,
        &serde_json::to_string(&wire).unwrap_or_default(),
        now,
        keypair,
    )
}

/// Shared builder for a resolved role-separation checkpoint (verdict or
/// enforcement) — mirrors [`build_signed_witness_checkpoint`]'s body once so
/// the two role builders never drift.
fn build_signed_role_checkpoint(
    condition_type: crate::models::ConditionType,
    namespace: &str,
    title: &str,
    resolved_by: &str,
    resolution_json: &str,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    use crate::models::CheckpointState;
    let mut cp = crate::models::Checkpoint {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: namespace.to_string(),
        title: title.to_string(),
        condition_type,
        condition: serde_json::Value::Null,
        state: CheckpointState::Resolved,
        created_by: resolved_by.to_string(),
        resolved_by: Some(resolved_by.to_string()),
        resolution: Some(resolution_json.to_string()),
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: Some(now),
        metadata: serde_json::Value::Null,
    };
    crate::identity::checkpoint_attest::sign_resolution_into(&mut cp, keypair)
        .context("sign role-separation checkpoint resolution")?;
    Ok(cp)
}

/// `true` when the `signed_events` head has advanced at least
/// [`WATERMARK_INTERVAL`] beyond the last witnessed head — the CHEAP,
/// no-side-effect pre-check the append chokepoints run BEFORE loading the
/// witness key (keeps key I/O off the per-append hot path).
#[must_use]
pub fn witness_interval_reached(head_sequence: i64) -> bool {
    head_sequence > 0
        && head_sequence.saturating_sub(LAST_WITNESSED_SEQ.load(Ordering::Relaxed))
            >= WATERMARK_INTERVAL
}

/// Claim the witness-emission slot for `head_sequence`. Returns `true` for the
/// single caller that should emit. `force` (graceful shutdown) bypasses the
/// interval and always claims the current head. Lock-free CAS on
/// [`LAST_WITNESSED_SEQ`]; concurrent callers crossing the same boundary
/// collapse to one emission.
#[must_use]
pub fn witness_claim_slot(head_sequence: i64, force: bool) -> bool {
    if head_sequence <= 0 {
        return false;
    }
    if force {
        LAST_WITNESSED_SEQ.store(head_sequence, Ordering::Relaxed);
        return true;
    }
    let last = LAST_WITNESSED_SEQ.load(Ordering::Relaxed);
    if head_sequence.saturating_sub(last) < WATERMARK_INTERVAL {
        return false;
    }
    LAST_WITNESSED_SEQ
        .compare_exchange(last, head_sequence, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

/// The dual-chain head bound into an [`crate::models::ConditionType::AuditHeadWitness`]
/// checkpoint's `resolution`. Both the `signed_events` and `memory_revisions`
/// heads are anchored so a truncation of EITHER chain is detectable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessDualHead {
    /// `MAX(sequence)` of `signed_events` at emission.
    pub signed_head_sequence: i64,
    /// Lowercase-hex head hash of the `signed_events` head row.
    pub signed_head_hash: String,
    /// `MAX(sequence)` of `memory_revisions` at emission.
    pub revisions_head_sequence: i64,
    /// Lowercase-hex head hash of the `memory_revisions` head row.
    pub revisions_head_hash: String,
}

/// One chain's head in the witness `resolution` wire shape. The field
/// identifiers ARE the JSON keys (no scattered string literals — a serde
/// struct is the pm-v3.1-clean way to name a fixed wire shape once).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct WitnessHeadWire {
    pub(super) head_sequence: i64,
    pub(super) head_hash: String,
}

/// v1.0.0 #1946 A (§5.1) — the additive PRESENT-ONLY rollback counter
/// sub-object bound into [`WitnessResolutionWire`] v2. `value` is the
/// monotonic counter the witness attests at emission (the `signed_events`
/// head sequence under the OSS source); `source` names WHERE the
/// authoritative counter lives, always a named const on the wire
/// ([`ROLLBACK_SOURCE_WITNESS_LOG`] for the OSS off-table head-anchor log,
/// [`ROLLBACK_SOURCE_TPM2_NV`] RESERVED-when-present — format only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackWire {
    /// Monotonic counter value at witness emission (OSS: `signed_events` head).
    pub value: i64,
    /// Named-const counter source (never a free-form string on the wire).
    pub source: String,
}

/// The versioned witness `resolution` wire shape (both chain heads). Field
/// order = declaration order → deterministic serialisation, so the signature
/// commits to a stable byte layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct WitnessResolutionWire {
    pub(super) v: i64,
    pub(super) signed_events: WitnessHeadWire,
    pub(super) memory_revisions: WitnessHeadWire,
    /// v1.0.0 #1946 A (§5.1) — present-only rollback counter sub-object.
    /// `skip_serializing_if`/`default` keep v1 records BYTE-IDENTICAL: a
    /// `None` serialises to the exact three-field v1 layout, so an on-disk v1
    /// witness checkpoint keeps verifying under its original signature. Only a
    /// v2 emission (rollback present) adds the trailing `rollback` key.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub(super) rollback: Option<RollbackWire>,
    /// v1.0.0 #2370 — present-only per-DATABASE identity: lowercase-hex
    /// SHA-256 over the domain-tagged, length-prefixed genesis (sequence=1)
    /// `signed_events` row ([`crate::signed_events::db_id_from_genesis_parts`]).
    /// Scopes the shared off-table head-anchor log per database so a second
    /// healthy DB on the same witness mount can never false-positive
    /// `RollbackCheck::Evidence` against another DB's anchors. Same additive
    /// discipline as `rollback`: `None` keeps v1/v2 records byte-identical.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub(super) db_id: Option<String>,
}

/// Serialise a [`WitnessDualHead`] into the versioned `resolution` JSON the
/// witness signature commits to (via `SignableCheckpointResolution`).
///
/// `db_id` present → `v: 3` (#2370); else `rollback` present → `v: 2` with
/// the trailing sub-object (§5.1 A); else → `v: 1`, byte-identical to every
/// pre-#1946 witness record.
pub(super) fn witness_resolution_json(
    dual: &WitnessDualHead,
    rollback: Option<RollbackWire>,
    db_id: Option<String>,
) -> String {
    let v = if db_id.is_some() {
        WITNESS_RESOLUTION_VERSION_V3
    } else if rollback.is_some() {
        WITNESS_RESOLUTION_VERSION_V2
    } else {
        WITNESS_RESOLUTION_VERSION
    };
    let wire = WitnessResolutionWire {
        v,
        signed_events: WitnessHeadWire {
            head_sequence: dual.signed_head_sequence,
            head_hash: dual.signed_head_hash.clone(),
        },
        memory_revisions: WitnessHeadWire {
            head_sequence: dual.revisions_head_sequence,
            head_hash: dual.revisions_head_hash.clone(),
        },
        rollback,
        db_id,
    };
    // to_string on a fixed-shape struct is infallible in practice.
    serde_json::to_string(&wire).unwrap_or_default()
}

/// Parse the full versioned `resolution` wire out of a witness checkpoint.
/// `None` when `cp` is not an audit-head witness or its resolution is absent /
/// malformed / a version this reader does not understand. Shared by
/// [`parse_witness_dual_head`] (dual-head consumers) and the #2370 per-DB
/// anchor-log scan (which additionally needs the `db_id` field).
pub(super) fn parse_witness_wire(cp: &crate::models::Checkpoint) -> Option<WitnessResolutionWire> {
    use crate::models::ConditionType;
    if cp.condition_type != ConditionType::AuditHeadWitness {
        return None;
    }
    let res = cp.resolution.as_deref()?;
    let wire: WitnessResolutionWire = serde_json::from_str(res).ok()?;
    // v1.0.0 #1946 A / #2370 — a v3-aware reader accepts the legacy v1, the
    // rollback-carrying v2, AND the db_id-carrying v3 shape (the dual-head
    // fields are identical across all three).
    if wire.v != WITNESS_RESOLUTION_VERSION
        && wire.v != WITNESS_RESOLUTION_VERSION_V2
        && wire.v != WITNESS_RESOLUTION_VERSION_V3
    {
        return None;
    }
    Some(wire)
}

/// Parse the dual-chain head back out of a witness checkpoint's `resolution`.
/// `None` when `cp` is not an audit-head witness or its resolution is absent /
/// malformed / a version this reader does not understand.
#[must_use]
pub fn parse_witness_dual_head(cp: &crate::models::Checkpoint) -> Option<WitnessDualHead> {
    let wire = parse_witness_wire(cp)?;
    Some(WitnessDualHead {
        signed_head_sequence: wire.signed_events.head_sequence,
        signed_head_hash: wire.signed_events.head_hash,
        revisions_head_sequence: wire.memory_revisions.head_sequence,
        revisions_head_hash: wire.memory_revisions.head_hash,
    })
}

/// Build + SIGN a resolved [`crate::models::ConditionType::AuditHeadWitness`]
/// checkpoint binding `dual` at wall-clock `now` (epoch seconds), signed by
/// `keypair` (the witness signer). The returned checkpoint is ready to
/// `checkpoints::insert` into either backend.
///
/// `rollback` (v1.0.0 #1946 A, §5.1) binds the present-only monotonic
/// counter sub-object into the signed resolution (`v: 2`). Pass `None` for
/// the legacy `v: 1` byte layout (used by the wire byte-compat pin).
///
/// # Errors
/// Propagates the [`crate::checkpoints::sign_resolution_into`] error (a
/// public-only keypair or a CBOR-encode fault).
pub fn build_signed_witness_checkpoint(
    dual: &WitnessDualHead,
    rollback: Option<RollbackWire>,
    db_id: Option<String>,
    now: i64,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<crate::models::Checkpoint> {
    use crate::models::{CheckpointState, ConditionType};
    let mut cp = crate::models::Checkpoint {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: WITNESS_CHECKPOINT_NAMESPACE.to_string(),
        title: WITNESS_CHECKPOINT_TITLE.to_string(),
        condition_type: ConditionType::AuditHeadWitness,
        condition: serde_json::Value::Null,
        state: CheckpointState::Resolved,
        created_by: WITNESS_RESOLVED_BY.to_string(),
        resolved_by: Some(WITNESS_RESOLVED_BY.to_string()),
        resolution: Some(witness_resolution_json(dual, rollback, db_id)),
        resolution_note: None,
        signature: Vec::new(),
        resolver_pubkey: Vec::new(),
        created_at: now,
        deadline_at: None,
        resolved_at: Some(now),
        metadata: serde_json::Value::Null,
    };
    crate::identity::checkpoint_attest::sign_resolution_into(&mut cp, keypair)
        .context("sign audit-head witness resolution")?;
    Ok(cp)
}
