// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory agents` subcommand execution and subkey-cert enrollment.

use super::types::{
    AgentsAction, AgentsArgs, refuse_store_url_on_sqlite_path, resolve_bind_api_key_token_inner,
};
use crate::cli::CliOutput;
use crate::cli::helpers::id_short;
use crate::identity::pubkey_bind;
use crate::models::field_names;
use crate::{db, identity, validate};
use anyhow::{Context as _, Result};
use std::path::Path;

/// `agents` handler.
pub fn run_agents(
    db_path: &Path,
    args: AgentsArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let conn = db::open(db_path)?;
    match args.action.unwrap_or(AgentsAction::List) {
        AgentsAction::List => {
            let agents = db::list_agents(&conn)?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({"count": agents.len(), "agents": agents})
                )?;
            } else if agents.is_empty() {
                writeln!(out.stdout, "no registered agents")?;
            } else {
                for a in &agents {
                    let caps = if a.capabilities.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", a.capabilities.join(","))
                    };
                    writeln!(
                        out.stdout,
                        "{}  type={}  registered={}  last_seen={}{}",
                        a.agent_id, a.agent_type, a.registered_at, a.last_seen_at, caps
                    )?;
                }
                writeln!(out.stdout, "{} registered agents", agents.len())?;
            }
        }
        AgentsAction::Register {
            agent_id,
            agent_type,
            capabilities,
        } => {
            validate::validate_agent_id(&agent_id)?;
            validate::validate_agent_type(&agent_type)?;
            let caps: Vec<String> = capabilities
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            validate::validate_capabilities(&caps)?;
            // #8775 — the same owner gate as `memory_agent_register`: an
            // enforced caller (`AI_MEMORY_AGENT_ID`) re-registers only its own
            // existing roster entry; minting a new entry stays as shipped.
            if db::get_agent(&conn, &agent_id)?.is_some() {
                crate::identity::object_owner::authorize_owner_mutation(
                    &crate::identity::object_owner::MutationPrincipal::from_process_env(),
                    &crate::identity::object_owner::owner_metadata(&agent_id),
                    &agent_id,
                    crate::identity::object_owner::funnel::AGENT_REGISTER,
                )
                .map_err(anyhow::Error::msg)?;
            }
            let id = db::register_agent(&conn, &agent_id, &agent_type, &caps)?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({
                        (field_names::REGISTERED): true,
                        "id": id,
                        "agent_id": agent_id,
                        (field_names::AGENT_TYPE): agent_type,
                        (field_names::CAPABILITIES): caps,
                    })
                )?;
            } else {
                writeln!(
                    out.stdout,
                    "registered {agent_id} (type={agent_type}, capabilities={})",
                    if caps.is_empty() {
                        "-".to_string()
                    } else {
                        caps.join(",")
                    }
                )?;
            }
        }
        AgentsAction::BindChallenge { agent_id, pubkey } => {
            // #3464 — the offline half of the handshake. Persist the challenge
            // in the SAME durable store `bind-key --proof-file` will consume:
            // the storage engine's conditional consume is the single-use
            // decision, including when two CLI invocations race.
            validate::validate_agent_id(&agent_id)?;
            validate::validate_agent_pubkey_b64(&pubkey)?;
            let canonical = identity::keypair::canonical_public_base64(&pubkey)?;
            let challenge = db::issue_pubkey_bind_challenge(
                &conn,
                &agent_id,
                &canonical,
                crate::identity::sentinels::DAEMON_PRINCIPAL,
            )?;
            let transcript = pubkey_bind::bind_challenge_transcript(
                &agent_id,
                &challenge.pubkey_b64,
                &challenge.nonce_b64,
                &challenge.expires_at,
            );
            use base64::Engine as _;
            let transcript_b64 =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&transcript);
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({
                        "agent_id": agent_id,
                        (field_names::AGENT_PUBKEY): challenge.pubkey_b64,
                        "nonce": challenge.nonce_b64,
                        (field_names::EXPIRES_AT): challenge.expires_at,
                        "transcript_b64": transcript_b64,
                    })
                )?;
            } else {
                writeln!(out.stdout, "nonce:         {}", challenge.nonce_b64)?;
                writeln!(out.stdout, "expires_at:    {}", challenge.expires_at)?;
                writeln!(out.stdout, "transcript_b64: {transcript_b64}")?;
                writeln!(
                    out.stdout,
                    "sign transcript_b64 with the candidate key, then \
                     `agents bind-key --proof-file <json>`"
                )?;
            }
        }
        AgentsAction::RevokeSubkeyCert { cert_id } => {
            let revoked = db::revoke_subkey_cert(&conn, &cert_id)?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({"revoked": revoked, "cert_id": cert_id})
                )?;
            } else if revoked {
                writeln!(out.stdout, "revoked subkey cert {cert_id}")?;
            } else {
                writeln!(
                    out.stdout,
                    "subkey cert {cert_id} was already revoked or is not enrolled"
                )?;
            }
        }
        AgentsAction::BindKey {
            agent_id,
            pubkey,
            proof_file,
        } => {
            validate::validate_agent_id(&agent_id)?;
            validate::validate_agent_pubkey_b64(&pubkey)?;
            let canonical = identity::keypair::canonical_public_base64(&pubkey)?;
            // #3464 — proof of possession, on this surface too. Either the
            // operator hands us an offline signature over a `bind-challenge`
            // transcript, or the private half is in the local key store and we
            // run the whole handshake in process. With neither, REFUSE: a bind
            // that cannot demonstrate the caller controls the key is exactly
            // the defect this gate exists to close, and the CLI is not exempt
            // from it just because it runs on the operator's machine. Storage
            // further limits this external witness to first bootstrap or an
            // idempotent same-key retry; distinct rotation uses
            // `identity succeed` and the predecessor signature.
            let proof = match &proof_file {
                Some(path) => {
                    let raw = std::fs::read_to_string(path)
                        .with_context(|| format!("reading bind proof file {}", path.display()))?;
                    let doc: serde_json::Value = serde_json::from_str(&raw)
                        .with_context(|| format!("parsing bind proof file {}", path.display()))?;
                    let field = |k: &str| -> Result<String> {
                        doc.get(k)
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string)
                            .ok_or_else(|| {
                                anyhow::anyhow!("bind proof file is missing the `{k}` string field")
                            })
                    };
                    let nonce = field("nonce")?;
                    let stated_expiry = field(field_names::EXPIRES_AT)?;
                    let signature = field(field_names::SIGNATURE_B64)?;
                    let challenge = db::consume_pubkey_bind_challenge(&conn, &agent_id, &nonce)?
                        .ok_or_else(|| anyhow::anyhow!(crate::errors::msg::BIND_PROOF_REFUSED))?;
                    if challenge.challenge().expires_at != stated_expiry {
                        return Err(anyhow::anyhow!(crate::errors::msg::BIND_PROOF_REFUSED));
                    }
                    pubkey_bind::PossessionProof::verify_challenge_response(
                        challenge, &agent_id, &canonical, &signature,
                    )
                    .map_err(|e| anyhow::anyhow!(crate::errors::msg::pubkey_bind_refused(e)))?
                }
                None => {
                    let dir = crate::identity::keypair::default_key_dir()?;
                    let kp =
                        crate::identity::keypair::load(&agent_id, &dir).with_context(|| {
                            format!(
                                "no bind proof supplied and no local private key for '{agent_id}': \
                             pass --proof-file with a signature over an `agents bind-challenge` \
                             transcript"
                            )
                        })?;
                    let signing = kp.private.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "the local keypair for '{agent_id}' is PUBLIC-ONLY, so possession \
                             cannot be proven; pass --proof-file instead"
                        )
                    })?;
                    if kp.public_base64() != canonical {
                        anyhow::bail!(
                            "the local private key for '{agent_id}' does not match --pubkey; \
                             pass --proof-file with a signature from the holder of that key"
                        );
                    }
                    db::prove_possession_with_conn(&conn, &agent_id, signing)?
                }
            };
            db::bind_agent_pubkey(&conn, &agent_id, &canonical, proof)?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({
                        "bound": true,
                        "agent_id": agent_id,
                        (field_names::AGENT_PUBKEY): canonical,
                    })
                )?;
            } else {
                writeln!(out.stdout, "bound pubkey for {agent_id}")?;
            }
        }
        AgentsAction::RevokeKey { agent_id } => {
            validate::validate_agent_id(&agent_id)?;
            db::revoke_agent_pubkey(&conn, &agent_id)?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({
                        "revoked": true,
                        "agent_id": agent_id,
                    })
                )?;
            } else {
                writeln!(out.stdout, "revoked pubkey for {agent_id}")?;
            }
        }
        AgentsAction::BindApiKey {
            agent_id,
            token,
            token_file,
            store_url,
        } => {
            refuse_store_url_on_sqlite_path(store_url.as_deref(), "bind-api-key")?;
            validate::validate_agent_id(&agent_id)?;
            let token = resolve_bind_api_key_token_inner(token.as_deref(), token_file.as_deref())?;
            let trimmed = token.trim();
            if trimmed.is_empty() {
                anyhow::bail!("api-key token must not be empty");
            }
            let token_sha256 = crate::handlers::identity_binding::api_key_sha256_hex(trimmed);
            // v1.0.0 #3535 — CLI PARITY with the HTTP route: a digest already
            // enrolled to a DIFFERENT agent is REFUSED, never re-pointed.
            // Re-asserting the same pair stays an idempotent success. The
            // refusal names no incumbent (the store outcome does not carry
            // one), so a paste error cannot be turned into a lookup of whose
            // key a token is.
            if matches!(
                db::bind_agent_api_key(&conn, &agent_id, &token_sha256)?,
                crate::storage::BindApiKeyOutcome::DigestBoundToAnotherAgent
            ) {
                anyhow::bail!(
                    "{}",
                    crate::errors::msg::api_key_digest_bound_to_another_agent(&agent_id)
                );
            }
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({
                        "bound": true,
                        "agent_id": agent_id,
                        "token_sha256": token_sha256,
                    })
                )?;
            } else {
                writeln!(
                    out.stdout,
                    "bound api-key for {agent_id} (sha256={token_sha256}); \
                     live within the daemon's refresh window (#3418)"
                )?;
            }
        }
        AgentsAction::RevokeApiKey {
            agent_id,
            store_url,
        } => {
            refuse_store_url_on_sqlite_path(store_url.as_deref(), "revoke-api-key")?;
            validate::validate_agent_id(&agent_id)?;
            let removed = db::revoke_agent_api_key(&conn, &agent_id)?;
            if json_out {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({
                        "revoked": true,
                        "agent_id": agent_id,
                        "bindings_removed": removed,
                    })
                )?;
            } else {
                writeln!(
                    out.stdout,
                    "revoked {removed} api-key binding(s) for {agent_id}; \
                     live within the daemon's refresh window (#3418)"
                )?;
            }
        }
        AgentsAction::EnrollSubkeyCert { file } => {
            enroll_subkey_cert(&conn, &file, json_out, out)?;
        }
        AgentsAction::SubkeyCerts { principal } => {
            let rows = db::list_subkey_certs(&conn, principal.as_deref())?;
            if json_out {
                use base64::Engine as _;
                let b64 = base64::engine::general_purpose::STANDARD;
                let certs: Vec<_> = rows
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "id": r.id,
                            (field_names::PRINCIPAL): r.principal,
                            (field_names::INSTANCE_KEY_ID): b64.encode(&r.instance_key_id),
                            (field_names::MODEL_VERSION_REF): b64.encode(&r.model_version_ref),
                            (field_names::NOT_BEFORE): r.not_before,
                            (field_names::NOT_AFTER): r.not_after,
                            "revoked": r.revoked,
                            (field_names::CREATED_AT): r.created_at,
                        })
                    })
                    .collect();
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::json!({"count": rows.len(), "subkey_certs": certs})
                )?;
            } else if rows.is_empty() {
                writeln!(out.stdout, "no sub-key certificates")?;
            } else {
                for r in &rows {
                    writeln!(
                        out.stdout,
                        "{}  principal={}  window=[{}..{}]  revoked={}",
                        id_short(&r.id),
                        r.principal,
                        r.not_before,
                        r.not_after,
                        r.revoked
                    )?;
                }
                writeln!(out.stdout, "{} sub-key certificate(s)", rows.len())?;
            }
        }
    }
    Ok(())
}

/// Pre-enroll a sub-key certificate: parse the JSON envelope, verify it under
/// the principal's bound root key, and TOFU-persist it (#1942, spec §2.3).
fn enroll_subkey_cert(
    conn: &rusqlite::Connection,
    file: &Path,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let raw = std::fs::read_to_string(file)
        .map_err(|e| anyhow::anyhow!("read cert file {}: {e}", file.display()))?;
    let v: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| anyhow::anyhow!("parse cert JSON: {e}"))?;
    let get_str = |k: &str| -> Result<String> {
        v.get(k)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("cert file missing string field `{k}`"))
    };
    let get_b64 = |k: &str| -> Result<Vec<u8>> {
        b64.decode(get_str(k)?.trim())
            .map_err(|e| anyhow::anyhow!("cert field `{k}` not base64: {e}"))
    };
    let principal = get_str(field_names::PRINCIPAL)?;
    validate::validate_agent_id(&principal)?;
    let instance_key_id = get_b64(field_names::INSTANCE_KEY_ID)?;
    let model_version_ref = get_b64(field_names::MODEL_VERSION_REF)?;
    let not_before = get_str(field_names::NOT_BEFORE)?;
    let not_after = get_str(field_names::NOT_AFTER)?;
    let cert_signature = get_b64(field_names::CERT_SIGNATURE)?;

    let root_b64 = db::agent_pubkey(conn, &principal)?.ok_or_else(|| {
        anyhow::anyhow!(
            "principal '{principal}' has no bound root key — run `ai-memory agents bind-key` first"
        )
    })?;
    let root = identity::keypair::decode_public_base64(&root_b64)
        .map_err(|e| anyhow::anyhow!("bound root key for '{principal}' is malformed: {e}"))?;
    let rec = identity::attest_v2::verify_and_record_cert(
        &root,
        &principal,
        &instance_key_id,
        &model_version_ref,
        &not_before,
        &not_after,
        &cert_signature,
    )
    .map_err(|e| anyhow::anyhow!("cert verification failed: {e}"))?;
    db::insert_subkey_cert(conn, &rec)?;
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "enrolled": true,
                "id": rec.id,
                "principal": rec.principal,
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "enrolled sub-key cert {} for {principal}",
            id_short(&rec.id)
        )?;
    }
    Ok(())
}
