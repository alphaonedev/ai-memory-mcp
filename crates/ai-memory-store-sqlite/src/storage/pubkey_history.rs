// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Schema-v97 public-key enrollment, history, and attestation resolution.

use super::{agent_pubkey, connection};
use crate::models::{AGENTS_NAMESPACE, field_names};
use anyhow::{Context as _, Result};
use chrono::Utc;
use rusqlite::{Connection, params};

#[cfg(feature = "sal-postgres")]
pub use crate::store::sal_types::{
    downgrade_registration_attestation, select_agent_pubkey_versions_for_attestation,
};
pub use crate::store::sal_types::{
    select_agent_pubkey_version_at, select_agent_pubkey_versions_with_revocations,
    strip_unproven_agent_pubkey_binding, validate_agent_pubkey_transition_time,
};

/// Bind (or rotate) an agent's Ed25519 public key into its `_agents`
/// registration row metadata (#626 Layer-3, Task 1.3 / C3).
///
/// The pubkey is the anchor the write-path attestation gate verifies
/// against: a signed write claiming `agent_id` is upgraded from *claimed*
/// to *attested* only when its signature verifies under the key bound
/// here. Stored under `metadata.agent_pubkey` (URL-safe-no-pad base64)
/// alongside a `pubkey_bound_at` RFC3339 timestamp for rotation
/// provenance.
///
/// The live-key mirror still rides in the registration row's JSON, while
/// schema v97 makes the append-only `agent_pubkey_history` ledger the trust
/// authority. `json_set` updates `metadata` and mirrored `content` only after
/// that ledger admits the binding in the same transaction; the v97 trigger
/// prevents any generic row write from creating an independent flat binding.
///
/// The agent MUST already be registered (`register_agent`) — binding a
/// key to an unregistered id is rejected so a stray pubkey can never
/// shadow a future legitimate registration.
///
/// # v1.0.0 #3464 — proof of possession, and the append-only history
///
/// The `proof` witness is the control. Pre-#3464 this funnel took a
/// SELF-ASSERTED key: admin-gated, curve-validated and audited, but with
/// nothing proving the caller held the matching private key. Anyone with the
/// admin role could bind a key they owned to another agent's id and then mint
/// `agent_attested` writes as that agent — the substrate's strongest
/// provenance claim, forgeable from a role claim.
/// [`crate::identity::pubkey_bind::PossessionProof`] has no
/// public constructor, so requiring one here makes the unproven bind
/// UNREPRESENTABLE on every present and future surface rather than merely
/// guarded at the ones that exist today (rust-1.98 ERRORS-09).
///
/// Re-binding no longer DESTROYS the previous key. Every distinct key is
/// appended to `agent_pubkey_history` with a dense 1-based `version` and a
/// `[bound_at, superseded_at)` window, so an `agent_attested` row signed under
/// an older key stays verifiable against the key that actually signed it (see
/// [`agent_pubkey_for_attestation_at`]). Re-binding the SAME key is idempotent:
/// it retains the history row's original `bound_at`/flat projection and
/// appends no version, so a `register_agent` refresh or retried bind cannot
/// move the validity boundary or inflate the ledger.
///
/// The history append and flat binding commit in one `BEGIN IMMEDIATE`
/// transaction. [`super::append_lineage_record`] calls the private no-transaction
/// helper while it already owns that transaction, avoiding a nested begin
/// without weakening atomicity.
///
/// # Errors
///
/// - the agent is not registered (no `_agents` row for `agent_id`)
/// - the history append or the underlying `UPDATE` fails
pub fn bind_agent_pubkey(
    conn: &Connection,
    agent_id: &str,
    pubkey_b64: &str,
    proof: crate::identity::pubkey_bind::PossessionProof,
) -> Result<()> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let pubkey_b64 = crate::identity::keypair::canonical_public_base64(pubkey_b64)
        .context("canonicalizing agent pubkey for bind")?;
    connection::in_write_txn(conn, || {
        let _sync = bind_agent_pubkey_no_tx(conn, agent_id, &pubkey_b64, &proof)?;
        Ok(())
    })
}

/// Authorize `proof` against the CURRENT ledger and flat state, then append
/// the version at `at`. The one authorization step shared by every bind
/// (live bind, lineage append and the #10027 restore replay).
/// Returns [`crate::identity::pubkey_bind::LineageKeySync`] naming whether the
/// agent's key was written or left unchanged (#10109, #10196, #10197).
fn authorize_and_append_version(
    conn: &Connection,
    agent_id: &str,
    pubkey_b64: &str,
    proof: &crate::identity::pubkey_bind::PossessionProof,
    at: &str,
) -> Result<crate::identity::pubkey_bind::LineageKeySync> {
    use crate::identity::pubkey_bind::{BindAuthorization, KeyUnchangedSource, LineageKeySync};
    use rusqlite::OptionalExtension as _;
    let flat_pubkey = agent_pubkey(conn, agent_id)?;
    let latest_history: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT pubkey_b64, superseded_at FROM agent_pubkey_history
             WHERE agent_id = ?1 ORDER BY version DESC LIMIT 1",
            params![agent_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let write_cap = match proof
        .authorize_storage_state_with_cause(
            agent_id,
            pubkey_b64,
            flat_pubkey.as_deref(),
            latest_history
                .as_ref()
                .map(|(key, superseded)| (key.as_str(), superseded.is_none())),
        )
        .map_err(|(err, cause)| anyhow::Error::new(err).context(cause))?
    {
        BindAuthorization::AlreadyBound => {
            return Ok(LineageKeySync::KeyUnchanged(
                KeyUnchangedSource::AuthorizedAlreadyBound,
            ));
        }
        BindAuthorization::BackfillHistoryOnly(backfill_cap) => {
            // #10231 / #10369 / #10370: flat-only legacy agent already holds
            // this exact canonical key in `_agents`. Validate `pubkey_bound_at`
            // (falling back to `_agents.created_at` when absent, matching v97
            // migration) through the shared `BackfillBoundAt` type, insert the
            // version-1 history row, and return `KeyUnchanged(FlatOnlyBackfill)`
            // without touching `_agents` or `memory_revisions`.
            let title = crate::models::agent_registration_title(agent_id);
            let (metadata_json, created_at): (String, Option<String>) = conn.query_row(
                "SELECT metadata, created_at
                 FROM memories WHERE namespace = ?1 AND title = ?2",
                params![AGENTS_NAMESPACE, &title],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let meta: serde_json::Value = serde_json::from_str(&metadata_json).map_err(|_| {
                anyhow::Error::new(
                    crate::identity::pubkey_bind::BackfillBoundAtError::MalformedMetadata,
                )
            })?;
            let bound_at = crate::identity::pubkey_bind::BackfillBoundAt::resolve(
                meta.get(field_names::PUBKEY_BOUND_AT),
                created_at.as_deref(),
                at,
            )?;
            return backfill_flat_only_pubkey_version(
                conn,
                agent_id,
                pubkey_b64,
                proof,
                backfill_cap,
                &bound_at,
            );
        }
        BindAuthorization::WriteRequired(cap) => cap,
    };
    append_agent_pubkey_version(
        conn,
        agent_id,
        pubkey_b64,
        flat_pubkey.as_deref(),
        proof,
        write_cap,
        at,
    )
}

/// One key hand-off of a verified lineage chain, replayed by
/// [`restore_lineage_bindings_no_tx`]: the successor key, the authority the
/// verified record grants, and the ledger `bound_at` for the version.
pub use crate::store::sal_types::LineageRebindStep;

/// v1.0.0 #10027 — replay a VERIFIED lineage chain's key hand-offs into the
/// destination ledger during a portability restore, inside the caller's
/// import transaction (3-agent vote 71472661, V-2).
///
/// Every step goes through the same authorization as a live bind
/// ([`authorize_and_append_version`]): the ledger stays the trust authority
/// and a step the current ledger does not authorize refuses the whole
/// restore. The flat `_agents` projection is then written ONCE from the open
/// ledger row, exactly as [`bind_agent_pubkey_no_tx`] writes it, except that
/// `updated_at` keeps the restored row's own stamp and no revision leaf is
/// emitted: the bundle's `memory_revisions` already carry the source's.
///
/// # Errors
/// The agent is not registered, a step is not authorized by the current
/// ledger, a `bound_at` is malformed or not after the previous version, or a
/// storage call fails.
/// Shared registration-count probe on `memories` by `(namespace, title)`.
pub const SQL_COUNT_MEMORY_BY_NS_TITLE: &str =
    "SELECT COUNT(*) FROM memories WHERE namespace = ?1 AND title = ?2";
/// Shared registration-id lookup on `memories` by `(namespace, title)`.
const SQL_SELECT_MEMORY_ID_BY_NS_TITLE: &str =
    "SELECT id FROM memories WHERE namespace = ?1 AND title = ?2";

pub fn restore_lineage_bindings_no_tx(
    conn: &Connection,
    agent_id: &str,
    steps: &[LineageRebindStep],
) -> Result<()> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let title = crate::models::agent_registration_title(agent_id);
    let registered: i64 = conn.query_row(
        SQL_COUNT_MEMORY_BY_NS_TITLE,
        params![AGENTS_NAMESPACE, &title],
        |r| r.get(0),
    )?;
    if registered == 0 {
        return Err(anyhow::anyhow!(
            crate::errors::msg::pubkey_bind_agent_not_registered(agent_id)
        ));
    }
    if steps.is_empty() {
        return Ok(());
    }
    for step in steps {
        let _ = authorize_and_append_version(
            conn,
            agent_id,
            &step.pubkey_b64,
            &step.proof,
            &step.bound_at,
        )?;
    }
    // The projection is written from the OPEN ledger row, never from a step.
    let (open_key, bound_at): (String, String) = conn.query_row(
        "SELECT pubkey_b64, bound_at FROM agent_pubkey_history
          WHERE agent_id = ?1 AND superseded_at IS NULL",
        params![agent_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    // APPEND-ONLY-SANCTIONED (#1823 G6) — RESTORE PROJECTION: the restored
    // registration row's binding is written from the open ledger row inside
    // the import transaction; the bundle's own `memory_revisions` already
    // carry the source's SUPERSEDE leaf for this exact bind, so a second
    // leaf here would fork the restored revision chain. The import's strip
    // re-encodes the row with `attest_level` in key order; it is removed and
    // set again with the binding so the keys land in the bind's own order.
    let affected = conn.execute(
        "UPDATE memories SET
            metadata = json_set(
                json_remove(metadata, '$.write_signature', '$.attest_level'),
                '$.agent_pubkey', ?3,
                '$.pubkey_bound_at', ?4,
                '$.attest_level', 'claimed'),
            content  = json_set(
                json_remove(content, '$.write_signature', '$.attest_level'),
                '$.agent_pubkey', ?3,
                '$.pubkey_bound_at', ?4,
                '$.attest_level', 'claimed')
         WHERE namespace = ?1 AND title = ?2",
        params![AGENTS_NAMESPACE, &title, &open_key, &bound_at],
    )?;
    if affected == 0 {
        return Err(anyhow::anyhow!(
            crate::errors::msg::pubkey_bind_agent_not_registered(agent_id)
        ));
    }
    restamp_registration_genesis_cid(conn, &title)
}

/// v1.0.0 #10027 — re-derive the restored registration row's `cid` /
/// `cid_genesis` from its genesis content. A live bind never re-addresses the
/// row, so the source's cid commits to the registration content as written
/// BEFORE any key binding; the import re-derived it over the stripped row,
/// which carries the strip's `attest_level` downgrade. The genesis content is
/// the restored content minus the binding fields the bind family writes
/// (`agent_pubkey`, `pubkey_bound_at`, `attest_level`, `write_signature`),
/// re-encoded the way the registration writes it. Content that is not a JSON
/// object keeps the cid the import derived.
fn restamp_registration_genesis_cid(conn: &Connection, title: &str) -> Result<()> {
    let id: String = conn.query_row(
        SQL_SELECT_MEMORY_ID_BY_NS_TITLE,
        params![AGENTS_NAMESPACE, title],
        |r| r.get(0),
    )?;
    let mut mem = conn
        .prepare_cached(super::SQL_SELECT_MEMORY_ROW_BY_ID)?
        .query_row(params![&id], super::row_to_memory)?;
    let Ok(serde_json::Value::Object(mut genesis)) =
        serde_json::from_str::<serde_json::Value>(&mem.content)
    else {
        return Ok(());
    };
    for field in [
        field_names::AGENT_PUBKEY,
        field_names::PUBKEY_BOUND_AT,
        field_names::ATTEST_LEVEL,
        field_names::WRITE_SIGNATURE,
    ] {
        genesis.remove(field);
    }
    mem.content = serde_json::to_string(&genesis).context("encode registration genesis")?;
    let stamp = crate::identity::cid::stamp_memory_cid(&mem);
    conn.execute(
        "UPDATE memories SET cid = ?1, cid_genesis = ?2 WHERE id = ?3",
        params![stamp.cid, stamp.genesis, &id],
    )?;
    Ok(())
}

/// In-transaction implementation shared with [`super::append_lineage_record`].
/// Returns [`crate::identity::pubkey_bind::LineageKeySync`] naming whether the
/// agent's key was written or left unchanged (#10109, #10196, #10197).
pub(super) fn bind_agent_pubkey_no_tx(
    conn: &Connection,
    agent_id: &str,
    pubkey_b64: &str,
    proof: &crate::identity::pubkey_bind::PossessionProof,
) -> Result<crate::identity::pubkey_bind::LineageKeySync> {
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    bind_agent_pubkey_no_tx_at(conn, agent_id, pubkey_b64, proof, &now)
}

/// In-transaction pubkey bind at an explicit RFC3339 timestamp `now` (#10112
/// R-9: ensures `K_old.superseded_at`, `K_new.bound_at`, the `_agents` row
/// update, and the `row_attestations` rebind row share ONE exact timestamp).
pub(super) fn bind_agent_pubkey_no_tx_at(
    conn: &Connection,
    agent_id: &str,
    pubkey_b64: &str,
    proof: &crate::identity::pubkey_bind::PossessionProof,
    now: &str,
) -> Result<crate::identity::pubkey_bind::LineageKeySync> {
    use crate::identity::pubkey_bind::LineageKeySync;
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let title = crate::models::agent_registration_title(agent_id);
    // Fail-closed BEFORE any ledger append: an unregistered agent must not
    // leave a history row behind (the flat UPDATE below is what has always
    // enforced this, and it still does — this probe only moves the refusal
    // ahead of the append so the two cannot disagree).
    let registered: i64 = conn.query_row(
        SQL_COUNT_MEMORY_BY_NS_TITLE,
        params![AGENTS_NAMESPACE, &title],
        |r| r.get(0),
    )?;
    if registered == 0 {
        return Err(anyhow::anyhow!(
            crate::errors::msg::pubkey_bind_agent_not_registered(agent_id)
        ));
    }
    let sync = authorize_and_append_version(conn, agent_id, pubkey_b64, proof, now)?;
    let LineageKeySync::KeyWritten(write_cap) = sync else {
        return Ok(sync);
    };
    // #9259 - the flat projection carries the OPEN history row's `bound_at`,
    // not `now`: a same-key rebind appends no version and keeps the original
    // validity boundary, so writing `now` would move it (and the v102 guard
    // aborts a projection that disagrees with the ledger).
    let bound_at: String = conn.query_row(
        "SELECT bound_at FROM agent_pubkey_history
          WHERE agent_id = ?1 AND superseded_at IS NULL",
        params![agent_id],
        |row| row.get(0),
    )?;
    let affected = conn.execute(
        "UPDATE memories SET
            metadata = json_set(
                json_remove(metadata, '$.write_signature'),
                '$.agent_pubkey', ?3,
                '$.pubkey_bound_at', ?4,
                '$.attest_level', 'claimed'),
            content  = json_set(
                json_remove(content, '$.write_signature'),
                '$.agent_pubkey', ?3,
                '$.pubkey_bound_at', ?4,
                '$.attest_level', 'claimed'),
            embedding = NULL, embedding_dim = NULL, embedding_space = NULL,
            updated_at = ?5
         WHERE namespace = ?1 AND title = ?2",
        params![AGENTS_NAMESPACE, &title, pubkey_b64, &bound_at, now],
    )?;
    if affected == 0 {
        return Err(anyhow::anyhow!(
            crate::errors::msg::pubkey_bind_agent_not_registered(agent_id)
        ));
    }
    // APPEND-ONLY-SANCTIONED (#1823 G6) — COW SUPERSEDE: the in-place
    // pubkey-bind UPDATE rewrites the registration row's content; append
    // ONE identity-only SUPERSEDE leaf in the same connection. Gated so
    // flag-OFF skips even the id lookup (byte-identical legacy path).
    if crate::config::append_only_enabled() {
        let mid: String = conn.query_row(
            SQL_SELECT_MEMORY_ID_BY_NS_TITLE,
            params![AGENTS_NAMESPACE, &title],
            |r| r.get(0),
        )?;
        crate::revisions::emit_revision_leaf_if_enabled(
            conn,
            &mid,
            crate::revisions::RecordKind::Supersede,
            None,
            AGENTS_NAMESPACE,
            None,
            now,
        )?;
    }
    Ok(LineageKeySync::KeyWritten(write_cap))
}

/// v1.0.0 #3464 — mint and PERSIST a proof-of-possession bind challenge.
///
/// The row is the source of truth, not an in-process cache: the certified
/// postgres tier supports several daemons on one SHARED store, so issuing the
/// challenge on one replica and answering it on another is a supported shape.
/// It also survives a restart, so a rolling deploy does not silently void
/// every outstanding enrolment.
///
/// `pubkey_b64` is pinned by the ISSUER here and re-checked at consume time,
/// so a live challenge can never be retargeted at a different candidate key.
///
/// # Errors
///
/// Surfaces the underlying `INSERT` failure.
pub fn issue_pubkey_bind_challenge(
    conn: &Connection,
    agent_id: &str,
    pubkey_b64: &str,
    issuer_daemon_id: &str,
) -> Result<crate::identity::pubkey_bind::BindChallenge> {
    use crate::identity::pubkey_bind as pb;
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let pubkey_b64 = crate::identity::keypair::canonical_public_base64(pubkey_b64)
        .context("canonicalizing candidate pubkey for bind challenge")?;
    let now = Utc::now();
    let challenge = pb::BindChallenge {
        nonce_b64: pb::new_challenge_nonce(),
        agent_id: agent_id.to_string(),
        pubkey_b64,
        // Canonical fixed-UTC rendering on BOTH the stored bound and every
        // comparison against it, so the TEXT `expires_at > ?` predicate is
        // exactly instant comparison rather than a byte comparison (#3279).
        expires_at: crate::validate::canonical_rfc3339(
            &(now + chrono::Duration::seconds(pb::BIND_CHALLENGE_TTL_SECS)).to_rfc3339(),
        ),
    };
    conn.execute(
        "INSERT INTO agent_pubkey_challenges
            (challenge_id, agent_id, pubkey_b64, nonce, issued_at, expires_at,
             consumed_at, issuer_daemon_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
        params![
            pb::new_challenge_id(),
            challenge.agent_id,
            challenge.pubkey_b64,
            challenge.nonce_b64,
            crate::validate::canonical_rfc3339(&now.to_rfc3339()),
            challenge.expires_at,
            issuer_daemon_id,
        ],
    )?;
    Ok(challenge)
}

/// v1.0.0 #3464 — atomically CONSUME the challenge `nonce_b64` was issued for.
///
/// Single use is the `consumed_at IS NULL` predicate of this one conditional
/// `UPDATE`: the storage engine's row-level write IS the admit-once decision,
/// never a check-then-act read, so two concurrent submissions of the same
/// captured answer can never BOTH be admitted (the v95 `attested_write_ledger`
/// discipline, where the constraint is the decision). The same `UPDATE` also
/// enforces expiry and binds the row to `agent_id`, so a challenge minted for
/// one agent cannot admit another.
///
/// Returns `Ok(None)` when the nonce is unknown, already consumed, expired, or
/// belongs to a different agent — the caller must treat all four alike and
/// refuse opaquely.
///
/// # Errors
///
/// Surfaces underlying query failures. A backend fault must NEVER flatten to
/// `Ok(None)`: that is indistinguishable from "no such challenge" and would
/// turn a transient error into a silent enrolment refusal.
pub fn consume_pubkey_bind_challenge(
    conn: &Connection,
    agent_id: &str,
    nonce_b64: &str,
) -> Result<Option<crate::identity::pubkey_bind::ConsumedBindChallenge>> {
    use rusqlite::OptionalExtension as _;
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let now = crate::validate::canonical_rfc3339(&Utc::now().to_rfc3339());
    let claimed = conn.execute(
        "UPDATE agent_pubkey_challenges SET consumed_at = ?3
         WHERE nonce = ?1 AND agent_id = ?2 AND consumed_at IS NULL AND expires_at > ?3",
        params![nonce_b64, agent_id, &now],
    )?;
    if claimed == 0 {
        return Ok(None);
    }
    // Only the winner of the conditional UPDATE reaches here, so this read
    // cannot race a second consumer.
    let row = conn
        .query_row(
            "SELECT nonce, agent_id, pubkey_b64, expires_at
             FROM agent_pubkey_challenges WHERE nonce = ?1",
            params![nonce_b64],
            |r| {
                Ok(crate::identity::pubkey_bind::BindChallenge {
                    nonce_b64: r.get(0)?,
                    agent_id: r.get(1)?,
                    pubkey_b64: r.get(2)?,
                    expires_at: r.get(3)?,
                })
            },
        )
        .optional()
        .with_context(|| format!("reading consumed bind challenge for {agent_id}"))?;
    Ok(row.map(crate::identity::pubkey_bind::ConsumedBindChallenge::from_storage))
}

/// v1.0.0 #3464 — reap bind challenges past their expiry.
///
/// Retention is bounded by the challenge TTL, never by history: the table
/// holds only short-lived enrolment state. Called from [`super::gc`]. Consumed rows
/// are reaped on the same expiry clock — the `consumed_at` stamp is forensic,
/// not a durable claim, and the single-use decision has already been made.
///
/// # Errors
///
/// Surfaces the underlying `DELETE` failure.
pub fn reap_expired_pubkey_bind_challenges(conn: &Connection) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let now = crate::validate::canonical_rfc3339(&Utc::now().to_rfc3339());
    let removed = conn.execute(
        "DELETE FROM agent_pubkey_challenges WHERE expires_at <= ?1",
        params![now],
    )?;
    Ok(removed)
}

/// v1.0.0 #3464 — the whole bind handshake in one call, for a caller that
/// HOLDS the candidate private key.
///
/// Issues a challenge, answers it with `signing_key`, and binds. The public
/// key is DERIVED from `signing_key`, so this entry point structurally cannot
/// bind a key the caller does not hold — it is a convenience, never a bypass.
/// Used by the CLI `agents bind-key` when the operator supplies the key file,
/// by provisioning helpers, and by tests.
///
/// # Errors
///
/// Propagates [`bind_agent_pubkey`]'s errors, plus a proof-verification
/// failure (which can only mean a broken crypto stack, since the proof is
/// minted here from the same key it is checked against).
pub fn bind_agent_pubkey_with_signing_key(
    conn: &Connection,
    agent_id: &str,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<()> {
    let pubkey_b64 = crate::identity::keypair::encode_public_base64(&signing_key.verifying_key());
    let proof = prove_possession_with_conn(conn, agent_id, signing_key)?;
    bind_agent_pubkey(conn, agent_id, &pubkey_b64, proof)
}

/// v1.0.0 #3464 — run the full DURABLE handshake for a caller that HOLDS the
/// candidate private key, on a direct connection: issue a challenge, sign it,
/// consume it, verify.
///
/// Not a bypass: the public key is DERIVED from `signing_key`, so this can
/// only ever mint a proof for a key the caller actually holds. It is the path
/// the CLI takes when the operator supplies the key file, and the path any
/// in-process provisioning helper should take.
///
/// # Errors
///
/// Propagates the challenge INSERT/UPDATE failures, and fails closed if the
/// freshly-issued challenge cannot be consumed (in practice only a clock jump
/// past the TTL between issue and consume).
pub fn prove_possession_with_conn(
    conn: &Connection,
    agent_id: &str,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<crate::identity::pubkey_bind::PossessionProof> {
    use crate::identity::pubkey_bind::{PossessionProof, sign_bind_challenge};
    let pubkey_b64 = crate::identity::keypair::encode_public_base64(&signing_key.verifying_key());
    let issued = issue_pubkey_bind_challenge(
        conn,
        agent_id,
        &pubkey_b64,
        crate::identity::sentinels::DAEMON_PRINCIPAL,
    )?;
    let signature = sign_bind_challenge(signing_key, &issued);
    let taken = consume_pubkey_bind_challenge(conn, agent_id, &issued.nonce_b64)?
        .ok_or_else(|| anyhow::anyhow!("bind challenge expired before it could be answered"))?;
    PossessionProof::verify_challenge_response(taken, agent_id, &pubkey_b64, &signature)
        .map_err(|e| anyhow::anyhow!(crate::errors::msg::pubkey_bind_refused(e)))
}

/// v1.0.0 #3464 — [`bind_agent_pubkey_with_signing_key`] for a loaded
/// [`crate::identity::keypair::AgentKeypair`].
///
/// # Errors
///
/// Refuses a PUBLIC-ONLY keypair: without the private half there is nothing to
/// prove possession with, and admitting the bind anyway would restore exactly
/// the #3464 defect.
pub fn bind_agent_pubkey_with_keypair(
    conn: &Connection,
    agent_id: &str,
    keypair: &crate::identity::keypair::AgentKeypair,
) -> Result<()> {
    let signing = keypair.private.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot bind pubkey for '{agent_id}': the loaded keypair is PUBLIC-ONLY, so \
             possession of the private key cannot be proven"
        )
    })?;
    bind_agent_pubkey_with_signing_key(conn, agent_id, signing)
}

pub use crate::store::sal_types::{AgentPubkeyVersion, AttestationPubkeyAt};

const PRAGMA_PUBKEY_HISTORY_COLS: &str = "PRAGMA table_info(agent_pubkey_history)";
const COL_REVOKED_AT: &str = "revoked_at";
const COL_COMPROMISED_FROM: &str = "compromised_from";

fn has_revocation_columns(conn: &Connection) -> Result<bool> {
    let mut stmt = conn
        .prepare(PRAGMA_PUBKEY_HISTORY_COLS)
        .context("inspecting agent_pubkey_history columns")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading agent_pubkey_history columns")?;
    Ok(cols.iter().any(|c| c == COL_REVOKED_AT) && cols.iter().any(|c| c == COL_COMPROMISED_FROM))
}

/// NHI-P0-2 (#10830) — idempotently ensure `revoked_at` and `compromised_from`
/// exist on `agent_pubkey_history` (covers upgraded pre-Patch-5 DBs without
/// requiring a schema-version bump).
///
/// # Errors
/// Propagates SQLite `ALTER TABLE` failures.
pub fn ensure_pubkey_history_revocation_columns(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare(PRAGMA_PUBKEY_HISTORY_COLS)?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !cols.iter().any(|c| c == COL_REVOKED_AT) {
        conn.execute(
            "ALTER TABLE agent_pubkey_history ADD COLUMN revoked_at TEXT",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == COL_COMPROMISED_FROM) {
        conn.execute(
            "ALTER TABLE agent_pubkey_history ADD COLUMN compromised_from TEXT",
            [],
        )?;
    }
    Ok(())
}

/// NHI-P0-2 (#10830) — stamp `revoked_at` and optional `compromised_from` on
/// `agent_pubkey_history` for `(agent_id, pubkey_b64)` inside the caller's
/// open transaction (called atomically by `append_lineage_record_in_tx` on
/// `LineageReason::Revocation`).
///
/// # Errors
/// Propagates canonicalization, DDL, or UPDATE failures.
pub fn mark_agent_pubkey_revoked_no_tx(
    conn: &Connection,
    agent_id: &str,
    pubkey_b64: &str,
    revoked_at: &str,
    compromised_from: Option<&str>,
) -> Result<()> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let canonical = crate::identity::keypair::canonical_public_base64(pubkey_b64)
        .context("canonicalizing revoked agent pubkey")?;
    ensure_pubkey_history_revocation_columns(conn)?;
    conn.execute(
        "UPDATE agent_pubkey_history
         SET revoked_at = COALESCE(revoked_at, ?3),
             compromised_from = COALESCE(compromised_from, ?4),
             superseded_at = COALESCE(superseded_at, ?3)
         WHERE agent_id = ?1 AND pubkey_b64 = ?2",
        params![agent_id, canonical, revoked_at, compromised_from],
    )
    .context("stamping revoked_at on agent_pubkey_history")?;
    Ok(())
}

/// NHI-P0-2 (#10830) — read every revoked `(predecessor_pubkey, not_before)`
/// pair from `agent_lineage` for `agent_id`. Tolerates an absent
/// `agent_lineage` table on minimal fixtures.
fn lineage_revoked_keys_sqlite(conn: &Connection, agent_id: &str) -> Result<Vec<(String, String)>> {
    let table_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type = 'table' AND name = 'agent_lineage')",
            [],
            |r| r.get(0),
        )
        .context("checking agent_lineage table existence")?;
    if !table_exists {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT predecessor_pubkey, not_before FROM agent_lineage \
         WHERE agent_id = ?1 AND reason = ?2 ORDER BY epoch ASC",
    )?;
    let rows = stmt.query_map(
        params![
            agent_id,
            crate::identity::lineage::LINEAGE_REASON_REVOCATION
        ],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
    )?;
    let mut out = Vec::new();
    for r in rows {
        let (pk, not_before) = r.context("reading agent_lineage revocation rows")?;
        let canon = crate::identity::keypair::canonical_public_base64(&pk).unwrap_or(pk);
        out.push((canon, not_before));
    }
    Ok(out)
}

fn has_suite_id_column(conn: &Connection) -> Result<bool> {
    let mut stmt = conn
        .prepare(PRAGMA_PUBKEY_HISTORY_COLS)
        .context("inspecting agent_pubkey_history suite_id column")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading agent_pubkey_history columns")?;
    Ok(cols.iter().any(|c| c == "suite_id"))
}

fn map_agent_pubkey_version(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentPubkeyVersion> {
    Ok(AgentPubkeyVersion {
        agent_id: row.get(0)?,
        version: row.get(1)?,
        pubkey_b64: row.get(2)?,
        bind_authority: row.get(3)?,
        proof_nonce: row.get(4)?,
        bound_at: row.get(5)?,
        superseded_at: row.get(6)?,
        revoked_at: None,
        compromised_from: None,
        suite_id: 0,
    })
}

fn map_agent_pubkey_version_with_rev(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AgentPubkeyVersion> {
    Ok(AgentPubkeyVersion {
        agent_id: row.get(0)?,
        version: row.get(1)?,
        pubkey_b64: row.get(2)?,
        bind_authority: row.get(3)?,
        proof_nonce: row.get(4)?,
        bound_at: row.get(5)?,
        superseded_at: row.get(6)?,
        revoked_at: row.get(7)?,
        compromised_from: row.get(8)?,
        suite_id: row.get(9)?,
    })
}

const SQL_SELECT_AGENT_PUBKEY_HISTORY: &str =
    "SELECT agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, superseded_at
     FROM agent_pubkey_history WHERE agent_id = ?1 ORDER BY version";

const SQL_SELECT_AGENT_PUBKEY_HISTORY_WITH_REV: &str =
    "SELECT agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, superseded_at,
            revoked_at, compromised_from, 0
     FROM agent_pubkey_history WHERE agent_id = ?1 ORDER BY version";

const SQL_SELECT_AGENT_PUBKEY_HISTORY_WITH_REV_AND_SUITE: &str =
    "SELECT agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, superseded_at,
            revoked_at, compromised_from, suite_id
     FROM agent_pubkey_history WHERE agent_id = ?1 ORDER BY version";

/// #10231 — insert the single version-1 backfill row into `agent_pubkey_history`
/// for a flat-only legacy agent whose canonical `_agents` key already matches
/// `pubkey_b64`. Consumes [`crate::identity::pubkey_bind::HistoryBackfillCap`]
/// and a validated [`crate::identity::pubkey_bind::BackfillBoundAt`] timestamp,
/// returning [`crate::identity::pubkey_bind::LineageKeySync::KeyUnchanged`]
/// (`FlatOnlyBackfill`) so callers never rewrite `_agents` or strip `write_signature`.
fn backfill_flat_only_pubkey_version(
    conn: &Connection,
    agent_id: &str,
    pubkey_b64: &str,
    proof: &crate::identity::pubkey_bind::PossessionProof,
    _backfill_cap: crate::identity::pubkey_bind::HistoryBackfillCap,
    bound_at: &crate::identity::pubkey_bind::BackfillBoundAt,
) -> Result<crate::identity::pubkey_bind::LineageKeySync> {
    use crate::identity::pubkey_bind::{KeyUnchangedSource, LineageKeySync};
    crate::storage::record_stop::gate_storage_conn(conn)?;
    conn.execute(
        "INSERT INTO agent_pubkey_history
            (agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, superseded_at)
         VALUES (?1, 1, ?2, ?3, ?4, ?5, NULL)",
        params![
            agent_id,
            pubkey_b64,
            proof.authority().as_str(),
            proof.nonce_b64(),
            bound_at.as_str(),
        ],
    )?;
    Ok(LineageKeySync::KeyUnchanged(
        KeyUnchangedSource::FlatOnlyBackfill,
    ))
}

/// v1.0.0 #3464 — append `pubkey_b64` as the agent's next key version, closing
/// the window on the key it supersedes.
///
/// Idempotent on the CURRENT key: if the still-open row already carries
/// `pubkey_b64` this is a no-op, so a repeated bind (or a `register_agent`
/// refresh that re-asserts the same key) cannot inflate the ledger or record a
/// rotation that did not happen.
///
/// APPEND-ONLY: no row is ever deleted and no `pubkey_b64` is ever rewritten.
/// The single mutation is stamping `superseded_at` on the one row whose window
/// is open, and it is guarded by `superseded_at IS NULL` so a concurrent
/// rotation cannot close the same window twice.
fn append_agent_pubkey_version(
    conn: &Connection,
    agent_id: &str,
    pubkey_b64: &str,
    flat_pubkey_b64: Option<&str>,
    proof: &crate::identity::pubkey_bind::PossessionProof,
    write_cap: crate::identity::pubkey_bind::BindWriteCap,
    now: &str,
) -> Result<crate::identity::pubkey_bind::LineageKeySync> {
    use crate::identity::pubkey_bind::{KeyUnchangedSource, LineageKeySync};
    use rusqlite::OptionalExtension as _;
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let latest: Option<(i64, String, String, Option<String>)> = conn
        .query_row(
            "SELECT version, pubkey_b64, bound_at, superseded_at
             FROM agent_pubkey_history WHERE agent_id = ?1
             ORDER BY version DESC LIMIT 1",
            params![agent_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let mut keys =
        conn.prepare("SELECT pubkey_b64 FROM agent_pubkey_history WHERE agent_id = ?1")?;
    let rows = keys
        .query_map(params![agent_id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if crate::identity::keypair::canonical_history_contains(pubkey_b64, &rows)? {
        if latest
            .as_ref()
            .is_some_and(|(_, live, _, end)| end.is_none() && live == pubkey_b64)
        {
            if flat_pubkey_b64 == Some(pubkey_b64) {
                return Ok(LineageKeySync::KeyUnchanged(
                    KeyUnchangedSource::HistoryReuseDefenseInDepth,
                ));
            }
            return Ok(LineageKeySync::KeyWritten(write_cap));
        }
        anyhow::bail!("refusing to reactivate a superseded or revoked agent pubkey");
    }
    if let Some((_, _, bound_at, superseded_at)) = latest.as_ref() {
        validate_agent_pubkey_transition_time(bound_at, superseded_at.as_deref(), now)?;
    }
    if latest
        .as_ref()
        .is_some_and(|(_, _, _, superseded_at)| superseded_at.is_none())
    {
        conn.execute(
            "UPDATE agent_pubkey_history SET superseded_at = ?2
             WHERE agent_id = ?1 AND superseded_at IS NULL",
            params![agent_id, now],
        )?;
    }
    // The next dense version. MAX over ALL rows (not just open ones), so a
    // revoked-then-rebound agent keeps a strictly increasing version sequence
    // and the composite PK can never collide.
    let next: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) + 1 FROM agent_pubkey_history WHERE agent_id = ?1",
        params![agent_id],
        |r| r.get(0),
    )?;
    conn.execute(
        "INSERT INTO agent_pubkey_history
            (agent_id, version, pubkey_b64, bind_authority, proof_nonce, bound_at, superseded_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
        params![
            agent_id,
            next,
            pubkey_b64,
            proof.authority().as_str(),
            proof.nonce_b64(),
            now,
        ],
    )?;
    Ok(LineageKeySync::KeyWritten(write_cap))
}

/// v1.0.0 #3464 — every key `agent_id` has ever been bound to, oldest first.
///
/// The append-only anchor set. An `agent_attested` row can be re-verified
/// against the key that actually signed it instead of only against whatever
/// key happens to be live today.
///
/// # Errors
///
/// Surfaces underlying query failures. NEVER flattens a backend fault into an
/// empty history: "this agent has no prior keys" is a durable provenance
/// claim, and a swallowed error would make old attested rows look unanchored
/// (the #3145 lesson on [`agent_pubkey`]).
pub fn agent_pubkey_versions(conn: &Connection, agent_id: &str) -> Result<Vec<AgentPubkeyVersion>> {
    let with_rev = has_revocation_columns(conn)?;
    let with_suite = has_suite_id_column(conn)?;
    let mut out = Vec::new();
    if with_rev {
        let sql = if with_suite {
            SQL_SELECT_AGENT_PUBKEY_HISTORY_WITH_REV_AND_SUITE
        } else {
            SQL_SELECT_AGENT_PUBKEY_HISTORY_WITH_REV
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![agent_id], map_agent_pubkey_version_with_rev)?;
        for r in rows {
            out.push(r.with_context(|| format!("reading pubkey history for {agent_id}"))?);
        }
    } else {
        let mut stmt = conn.prepare(SQL_SELECT_AGENT_PUBKEY_HISTORY)?;
        let rows = stmt.query_map(params![agent_id], map_agent_pubkey_version)?;
        for r in rows {
            out.push(r.with_context(|| format!("reading pubkey history for {agent_id}"))?);
        }
    }
    // NHI-P0-2: overlay any `LineageReason::Revocation` record from `agent_lineage`.
    let lineage_revoked = lineage_revoked_keys_sqlite(conn, agent_id)?;
    for row in &mut out {
        if row.revoked_at.is_none()
            && let Some((_, revoked_at)) =
                lineage_revoked.iter().find(|(pk, _)| pk == &row.pubkey_b64)
        {
            row.revoked_at = Some(revoked_at.clone());
        }
    }
    Ok(out)
}

/// NHI-P0-3 + NHI-P0-2 (`#10830`) — SQLite-backed history-aware verifying-key
/// lookup: merges `agent_pubkey_history`, `agent_lineage` revocations (even
/// when `agent_pubkey_history` is empty), and on-disk active + archived
/// `.pub.<ts>` keys. Fails closed on DB query errors.
///
/// # Errors
/// Propagates SQLite query errors reading `agent_pubkey_history` or
/// `agent_lineage`.
pub fn lookup_verifying_keys_at_sqlite(
    conn: &Connection,
    agent_id: &str,
    at_ts: Option<i64>,
) -> Result<Vec<ed25519_dalek::VerifyingKey>> {
    let history = agent_pubkey_versions(conn, agent_id)?;
    let extra_revoked: Vec<String> = lineage_revoked_keys_sqlite(conn, agent_id)?
        .into_iter()
        .map(|(pk, _)| pk)
        .collect();
    Ok(
        crate::identity::verify::lookup_verifying_keys_at_with_history_and_revocations(
            agent_id,
            at_ts,
            None,
            Some(&history),
            &extra_revoked,
        ),
    )
}

/// NHI-P0-2 (`#10830`) — returns `true` if `key` is marked revoked for
/// `agent_id` in either `agent_pubkey_history` or `agent_lineage`.
///
/// # Errors
/// Propagates SQLite query errors (fail-closed).
pub fn is_verifying_key_revoked_sqlite(
    conn: &Connection,
    agent_id: &str,
    key: &ed25519_dalek::VerifyingKey,
) -> Result<bool> {
    let target = key.to_bytes();
    for row in agent_pubkey_versions(conn, agent_id)? {
        if row.revoked_at.is_some()
            && let Ok(vk) = crate::identity::keypair::decode_public_base64(&row.pubkey_b64)
            && vk.to_bytes() == target
        {
            return Ok(true);
        }
    }
    for (pk, _) in lineage_revoked_keys_sqlite(conn, agent_id)? {
        if let Ok(vk) = crate::identity::keypair::decode_public_base64(&pk)
            && vk.to_bytes() == target
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// v1.0.0 #3464 — the key that was live for `agent_id` at `at_rfc3339`.
///
/// Uses strict half-open `[bound_at, superseded_at)` windows; the handoff
/// instant belongs to the successor. RFC3339 values compare by instant.
///
/// # Errors
///
/// Surfaces underlying query failures and refuses malformed, missing-version,
/// backwards, or overlapping history (never flattened to `Ok(None)`).
pub fn agent_pubkey_at(
    conn: &Connection,
    agent_id: &str,
    at_rfc3339: &str,
) -> Result<Option<AgentPubkeyVersion>> {
    let versions = agent_pubkey_versions(conn, agent_id)?;
    Ok(select_agent_pubkey_version_at(&versions, at_rfc3339)?.cloned())
}

/// Resolve skew-eligible non-revoked keys for PERSISTED re-verification,
/// cross-checking `agent_lineage` for `LineageReason::Revocation` (NHI-P0-2).
/// History misses never fall through to the current flat key; only
/// zero-history identities may use the legacy fallback. Live admission must
/// call [`agent_pubkey`].
///
/// # Errors
///
/// Fails closed on malformed, overlapping, or otherwise ambiguous history,
/// and propagates backend lookup errors.
pub fn agent_pubkey_for_attestation_at(
    conn: &Connection,
    agent_id: &str,
    at_rfc3339: &str,
) -> Result<AttestationPubkeyAt> {
    let title = crate::models::agent_registration_title(agent_id);
    let with_rev = has_revocation_columns(conn)?;
    let with_suite = has_suite_id_column(conn)?;
    let sql = match (with_rev, with_suite) {
        (true, true) => {
            "SELECT history.agent_id, history.version, history.pubkey_b64,
                    history.bind_authority, history.proof_nonce,
                    history.bound_at, history.superseded_at,
                    history.revoked_at, history.compromised_from,
                    (SELECT json_extract(metadata, '$.agent_pubkey')
                     FROM memories WHERE namespace = ?2 AND title = ?3 LIMIT 1),
                    COALESCE(history.suite_id, 0)
             FROM (SELECT 1) AS snapshot
             LEFT JOIN agent_pubkey_history AS history ON history.agent_id = ?1
             ORDER BY history.version"
        }
        (true, false) => {
            "SELECT history.agent_id, history.version, history.pubkey_b64,
                    history.bind_authority, history.proof_nonce,
                    history.bound_at, history.superseded_at,
                    history.revoked_at, history.compromised_from,
                    (SELECT json_extract(metadata, '$.agent_pubkey')
                     FROM memories WHERE namespace = ?2 AND title = ?3 LIMIT 1),
                    0
             FROM (SELECT 1) AS snapshot
             LEFT JOIN agent_pubkey_history AS history ON history.agent_id = ?1
             ORDER BY history.version"
        }
        (false, _) => {
            "SELECT history.agent_id, history.version, history.pubkey_b64,
                    history.bind_authority, history.proof_nonce,
                    history.bound_at, history.superseded_at,
                    NULL, NULL,
                    (SELECT json_extract(metadata, '$.agent_pubkey')
                     FROM memories WHERE namespace = ?2 AND title = ?3 LIMIT 1),
                    0
             FROM (SELECT 1) AS snapshot
             LEFT JOIN agent_pubkey_history AS history ON history.agent_id = ?1
             ORDER BY history.version"
        }
    };
    let mut statement = conn.prepare(sql)?;
    let rows = statement.query_map(params![agent_id, AGENTS_NAMESPACE, title], |row| {
        let history_agent_id: Option<String> = row.get(0)?;
        let version = match history_agent_id {
            Some(history_agent_id) => Some(AgentPubkeyVersion {
                agent_id: history_agent_id,
                version: row.get(1)?,
                pubkey_b64: row.get(2)?,
                bind_authority: row.get(3)?,
                proof_nonce: row.get(4)?,
                bound_at: row.get(5)?,
                superseded_at: row.get(6)?,
                revoked_at: row.get(7)?,
                compromised_from: row.get(8)?,
                suite_id: row.get(10)?,
            }),
            None => None,
        };
        Ok((version, row.get::<_, Option<String>>(9)?))
    })?;
    let mut versions = Vec::new();
    let mut legacy_flat = None;
    for row in rows {
        let (version, flat) = row
            .with_context(|| format!("reading timestamp-specific pubkey history for {agent_id}"))?;
        if legacy_flat.is_none() {
            legacy_flat = flat;
        }
        if let Some(version) = version {
            versions.push(version);
        }
    }

    // NHI-P0-2 (#10830) — cross-check `agent_lineage` for `LineageReason::Revocation`.
    let lineage_revoked = lineage_revoked_keys_sqlite(conn, agent_id)?;
    let mut revoked_pubkeys_b64: Vec<String> = Vec::new();
    for (pk, revoked_at) in &lineage_revoked {
        if !revoked_pubkeys_b64.contains(pk) {
            revoked_pubkeys_b64.push(pk.clone());
        }
        for row in &mut versions {
            if row.revoked_at.is_none() && &row.pubkey_b64 == pk {
                row.revoked_at = Some(revoked_at.clone());
            }
        }
    }

    if versions.is_empty() {
        let candidate_pubkeys_b64: Vec<String> = legacy_flat
            .into_iter()
            .filter(|pk| {
                let canon = crate::identity::keypair::canonical_public_base64(pk)
                    .unwrap_or_else(|_| pk.clone());
                !revoked_pubkeys_b64.contains(&canon)
            })
            .collect();
        return Ok(AttestationPubkeyAt {
            candidate_pubkeys_b64,
            history_exists: false,
            revoked_pubkeys_b64,
        });
    }
    let selected = select_agent_pubkey_versions_with_revocations(&versions, at_rfc3339)?;
    for row in selected.revoked_keys {
        if !revoked_pubkeys_b64.contains(&row.pubkey_b64) {
            revoked_pubkeys_b64.push(row.pubkey_b64.clone());
        }
    }
    Ok(AttestationPubkeyAt {
        candidate_pubkeys_b64: selected
            .active_candidates
            .into_iter()
            .map(|version| version.pubkey_b64.clone())
            .collect(),
        history_exists: true,
        revoked_pubkeys_b64,
    })
}
