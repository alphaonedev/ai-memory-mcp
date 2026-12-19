// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Threshold recovery ceremony verbs (`register-recovery-key`, `recover-prepare`, `sign-recovery`, `recover`).

use super::types::{
    ARCHIVED_PUB_FIELD, PUBLIC_KEY_B64_FIELD, decode_recovery_b64, resolve_lineage_id,
    write_archived_prior_pub_line, write_head_pub_line,
};
use crate::cli::CliOutput;
use crate::identity::keypair;
use crate::validate;
use anyhow::{Context, Result, bail};
use std::path::Path;

pub(super) fn register_recovery_key(
    db_path: &Path,
    dir: &Path,
    explicit_agent_id: Option<&str>,
    recovery_pubkey: &str,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let id = resolve_lineage_id(explicit_agent_id)?;
    let kp = keypair::load(&id, dir)
        .with_context(|| format!("loading keypair for {id} (run `identity generate` first)"))?;
    let conn = crate::db::open(db_path)?;
    // Self-succession: the head key re-signs itself carrying the new
    // recovery commitment — the head does not change, the epoch does.
    // #10118 / #10141: validate and append inside ONE IMMEDIATE WriteTxn.
    let txn = crate::storage::connection::WriteTxn::begin(&conn).map_err(|err| {
        if crate::storage::connection::is_sqlite_busy_or_locked(&err) {
            anyhow::Error::new(crate::storage::connection::StoreBusyRefusal { source: err })
        } else {
            anyhow::Error::new(err)
                .context("register_recovery_key: begin write transaction (#10141)")
        }
    })?;
    let checked = crate::db::succession_preconditions_in_tx(&txn, &id, &kp)?;
    let record = crate::db::append_succession_in_tx(
        &txn,
        checked,
        &kp.public_base64(),
        Some(recovery_pubkey),
    )?;
    txn.commit()
        .context("register_recovery_key: commit transaction (#10141)")?;
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "recovery_key_registered": true,
                "agent_id": id,
                "epoch": record.epoch,
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "registered recovery key for {id} (epoch {}) — the recovery VERIFY path \
             lands in v1.0; this commits the key for forward-compat only",
            record.epoch
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// v1.0.0 G17 (#1831) — M-of-N threshold key recovery ceremony.
//
// Honest scope: SINGLE-NODE key-LOSS recovery. The M-of-N recovery-quorum
// signatures + the lineage chain are ATTESTABLE; guardian-key custody +
// enrollment (AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS) are ESTIMABLE /
// operational (same custody boundary as the #1957 approver quorum).
// Cross-host propagation stays deferred like the rest of the lineage layer.
// ---------------------------------------------------------------------------

pub(super) fn recover_prepare(
    db_path: &Path,
    explicit_agent_id: Option<&str>,
    successor_pubkey: &str,
    from_seq: Option<u64>,
    recovery_pubkey: Option<&str>,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    use base64::Engine as _;
    let id = resolve_lineage_id(explicit_agent_id)?;
    let conn = crate::db::open(db_path)?;
    let not_before = chrono::Utc::now().to_rfc3339();
    let (record, challenge) = crate::db::prepare_recovery_challenge(
        &conn,
        &id,
        successor_pubkey,
        from_seq,
        recovery_pubkey,
        &not_before,
    )?;
    let challenge_b64 = base64::engine::general_purpose::STANDARD.encode(&challenge);
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "recovery_prepared": true,
                "agent_id": id,
                "epoch": record.epoch,
                "successor_pubkey": record.successor_pubkey_b64,
                (crate::models::field_names::NOT_BEFORE): record.not_before,
                "from_seq": from_seq,
                "challenge_b64": challenge_b64,
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "prepared recovery for {id} (epoch {}) — distribute the challenge to each \
             enrolled recovery guardian:",
            record.epoch
        )?;
        writeln!(out.stdout, "  not_before   = {}", record.not_before)?;
        writeln!(out.stdout, "  challenge_b64 = {challenge_b64}")?;
        writeln!(
            out.stdout,
            "each guardian runs: ai-memory identity sign-recovery --agent-id <guardian> \
             --challenge {challenge_b64}"
        )?;
        writeln!(
            out.stdout,
            "then complete: ai-memory identity recover --agent-id {id} --successor-pubkey {} \
             --not-before {} --attestation <pub:sig> ...",
            record.successor_pubkey_b64, record.not_before
        )?;
    }
    Ok(())
}

pub(super) fn sign_recovery(
    dir: &Path,
    explicit_agent_id: Option<&str>,
    challenge: &str,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    use base64::Engine as _;
    use ed25519_dalek::Signer;
    let id = resolve_lineage_id(explicit_agent_id)?;
    let kp = keypair::load(&id, dir).with_context(|| {
        format!("loading guardian keypair for {id} (run `identity generate` first)")
    })?;
    let signing = kp
        .private
        .as_ref()
        .with_context(|| format!("guardian keypair for {id} is public-only — cannot sign"))?;
    let challenge_bytes = decode_recovery_b64(challenge).context("decoding --challenge")?;
    let sig = signing.sign(&challenge_bytes);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
    let guardian_pub = kp.public_base64();
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "signed": true,
                "guardian_pubkey_b64": guardian_pub,
                (crate::models::field_names::SIGNATURE_B64): sig_b64,
                "attestation": format!("{guardian_pub}:{sig_b64}"),
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "signed recovery challenge as guardian {id}; hand this attestation back:"
        )?;
        writeln!(out.stdout, "  {guardian_pub}:{sig_b64}")?;
    }
    Ok(())
}

/// Resolve `K_new`'s signing keypair strictly inside `dir` (#10112 Option B,
/// R-4, R-8, R-14). Never prints, logs, or copies private key material outside
/// `dir`. Returns `(loaded_keypair, staged_label_if_different_from_agent)`.
pub(super) fn resolve_recovery_k_new_in_dir(
    dir: &Path,
    agent_id: &str,
    successor_pubkey: &str,
    explicit_label: Option<&str>,
) -> Result<(Option<keypair::AgentKeypair>, Option<String>)> {
    if let Some(label) = explicit_label {
        validate::validate_agent_id_shape(label)?;
        if !keypair::agent_pub_path(dir, label).exists() {
            // Defer missing-key refusal to `recovery_preconditions` so the
            // guardian M-of-N quorum is ALWAYS verified first (#10112 R-1).
            return Ok((None, None));
        }
        let kp = keypair::load(label, dir)?;
        let staged = (label != agent_id).then(|| label.to_string());
        return Ok((Some(kp), staged));
    }
    let target_pub =
        keypair::decode_public_base64(successor_pubkey).context("decoding --successor-pubkey")?;
    // First check `<agent_id>` itself (covers idempotent post-commit resume, R-6).
    if keypair::agent_pub_path(dir, agent_id).exists()
        && let Ok(kp) = keypair::load(agent_id, dir)
        && kp.public.to_bytes() == target_pub.to_bytes()
    {
        return Ok((Some(kp), None));
    }
    // Otherwise scan `dir` for a staged `<label>.pub` matching `target_pub`.
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok((None, None));
    };
    let mut labels: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        if let Some(stem) = name_str.strip_suffix(keypair::PUB_SUFFIX)
            && !stem.is_empty()
            && !stem.contains('.')
        {
            labels.push(stem.to_string());
        }
    }
    labels.sort();
    for label in labels {
        let Ok(pk) = keypair::load_public(&label, dir) else {
            continue;
        };
        if pk.to_bytes() == target_pub.to_bytes() {
            let kp = keypair::load(&label, dir)?;
            let staged = (label != agent_id).then_some(label);
            return Ok((Some(kp), staged));
        }
    }
    Ok((None, None))
}

pub(super) struct RecoverCmdArgs<'a> {
    pub(super) explicit_agent_id: Option<&'a str>,
    pub(super) successor_pubkey: &'a str,
    pub(super) not_before: &'a str,
    pub(super) from_seq: Option<u64>,
    pub(super) recovery_pubkey: Option<&'a str>,
    pub(super) successor_key_id: Option<&'a str>,
    pub(super) verify_only: bool,
    pub(super) attestations: &'a [String],
}

pub(super) fn recover(
    db_path: &Path,
    dir: &Path,
    args: &RecoverCmdArgs<'_>,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let id = resolve_lineage_id(args.explicit_agent_id)?;
    if args.attestations.is_empty() {
        bail!("no --attestation presented — collect M guardian attestations via sign-recovery");
    }
    let mut quorum: Vec<crate::identity::lineage::RecoveryAttestation> =
        Vec::with_capacity(args.attestations.len());
    for att in args.attestations {
        let (pk, sig) = att.split_once(':').with_context(|| {
            format!("malformed --attestation '{att}' (expected guardian_pubkey_b64:signature_b64)")
        })?;
        let signature = decode_recovery_b64(sig)
            .with_context(|| format!("decoding signature in --attestation for {pk}"))?;
        quorum.push(crate::identity::lineage::RecoveryAttestation {
            guardian_pubkey_b64: pk.trim().to_string(),
            signature,
        });
    }
    let conn = crate::db::open(db_path)?;

    // Resolve signing arm posture strictly inside `dir` (R-4, R-8, R-14).
    // `recovery_preconditions` ALWAYS verifies the guardian M-of-N quorum
    // FIRST (R-1) before inspecting `arm`, so a quorum shortfall is never
    // masked by a missing or mismatched `K_new`.
    let (loaded_k_new, staged_label) = if args.verify_only {
        (None, None)
    } else {
        resolve_recovery_k_new_in_dir(dir, &id, args.successor_pubkey, args.successor_key_id)?
    };
    let arm = if args.verify_only {
        crate::db::RecoveryArm::VerifyOnly
    } else if let Some(sk) = loaded_k_new.as_ref().and_then(|kp| kp.private.as_ref()) {
        crate::db::RecoveryArm::Signing(sk)
    } else {
        crate::db::RecoveryArm::MissingPrivateKey
    };

    let req = crate::db::RecoveryRequest {
        agent_id: &id,
        successor_pubkey_b64: args.successor_pubkey,
        quorum: &quorum,
        suspected_compromise_from_seq: args.from_seq,
        recovery_pubkey_b64: args.recovery_pubkey,
        not_before: args.not_before,
        staged_key_label: staged_label.as_deref(),
    };
    let checked = crate::db::recovery_preconditions(&conn, dir, &req, arm)?;
    let outcome = crate::db::execute_recovery_rebind(&conn, checked)?;
    let record = outcome.record;
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "recovered": true,
                "agent_id": id,
                "epoch": record.epoch,
                (PUBLIC_KEY_B64_FIELD): record.successor_pubkey_b64,
                (ARCHIVED_PUB_FIELD): outcome.archived_pub.display().to_string(),
                "guardians_presented": quorum.len(),
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "RECOVERED identity {id} to a fresh head via M-of-N guardian quorum (epoch {})",
            record.epoch
        )?;
        write_head_pub_line(out, &record.successor_pubkey_b64)?;
        write_archived_prior_pub_line(out, &outcome.archived_pub)?;
    }
    Ok(())
}
