// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Typed SQLite CRUD and signed atomic mutation helpers for `governance_rules`.

use super::signing::{canonical_bytes_for_signing, rule_is_operator_verified};
use super::types::{
    ATTEST_OPERATOR_SIGNED, OPERATOR_SIGNED_ATTEST_LEVEL, PINNED_RULES_HARD_CAP, Rule,
};
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

fn table_has_pinned_column(conn: &Connection) -> bool {
    let Ok(mut stmt) = conn.prepare("PRAGMA table_info(governance_rules)") else {
        return false;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return false;
    };
    while let Ok(Some(row)) = rows.next() {
        if row
            .get::<_, String>(1)
            .is_ok_and(|name| name == crate::models::field_names::PINNED)
        {
            return true;
        }
    }
    false
}

/// Insert a fresh rule. Returns an error if `id` already exists —
/// callers that want upsert semantics should call [`get`] first.
///
/// # Errors
///
/// Propagates SQLite errors. The `severity` value is enforced by the
/// table CHECK constraint (one of `refuse`/`warn`/`log`); a bad
/// value here will surface as a constraint error.
pub fn insert(conn: &Connection, rule: &Rule) -> Result<()> {
    if table_has_pinned_column(conn) {
        conn.execute(
            "INSERT INTO governance_rules (
                 id, kind, matcher, severity, reason, namespace,
                 created_by, created_at, enabled, signature, attest_level, pinned
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                rule.id,
                rule.kind,
                rule.matcher,
                rule.severity,
                rule.reason,
                rule.namespace,
                rule.created_by,
                rule.created_at,
                i64::from(rule.enabled),
                rule.signature,
                rule.attest_level,
                i64::from(rule.pinned),
            ],
        )
        .with_context(|| format!("rules_store::insert: id={}", rule.id))?;
    } else {
        if rule.pinned {
            anyhow::bail!(
                "rules_store::insert: cannot persist pinned rule '{}' on pre-v110 schema without `pinned` column",
                rule.id
            );
        }
        conn.execute(
            "INSERT INTO governance_rules (
                 id, kind, matcher, severity, reason, namespace,
                 created_by, created_at, enabled, signature, attest_level
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                rule.id,
                rule.kind,
                rule.matcher,
                rule.severity,
                rule.reason,
                rule.namespace,
                rule.created_by,
                rule.created_at,
                i64::from(rule.enabled),
                rule.signature,
                rule.attest_level,
            ],
        )
        .with_context(|| format!("rules_store::insert: id={}", rule.id))?;
    }
    Ok(())
}

/// Fetch a rule by id. Returns `None` when no row matches.
///
/// # Errors
///
/// Propagates SQLite errors. A row whose `enabled` column is not 0/1
/// or whose `severity` is outside the CHECK list will still
/// deserialize — the engine treats unknown severities as `Log`
/// (defensive), so the returned row is consumable.
pub fn get(conn: &Connection, id: &str) -> Result<Option<Rule>> {
    let sql = if table_has_pinned_column(conn) {
        "SELECT id, kind, matcher, severity, reason, namespace,
                created_by, created_at, enabled, signature, attest_level, pinned
         FROM governance_rules WHERE id = ?1"
    } else {
        "SELECT id, kind, matcher, severity, reason, namespace,
                created_by, created_at, enabled, signature, attest_level
         FROM governance_rules WHERE id = ?1"
    };
    let row = conn
        .query_row(sql, params![id], row_to_rule)
        .optional()
        .with_context(|| format!("rules_store::get: id={id}"))?;
    Ok(row)
}

/// List every rule in the table (enabled and disabled). Ordered by
/// `id ASC` for deterministic CLI output.
///
/// # Errors
///
/// Propagates SQLite errors.
pub fn list(conn: &Connection) -> Result<Vec<Rule>> {
    let sql = if table_has_pinned_column(conn) {
        "SELECT id, kind, matcher, severity, reason, namespace,
                created_by, created_at, enabled, signature, attest_level, pinned
         FROM governance_rules ORDER BY id ASC"
    } else {
        "SELECT id, kind, matcher, severity, reason, namespace,
                created_by, created_at, enabled, signature, attest_level
         FROM governance_rules ORDER BY id ASC"
    };
    let mut stmt = conn.prepare(sql).context("rules_store::list: prepare")?;
    let rows = stmt
        .query_map([], row_to_rule)
        .context("rules_store::list: query_map")?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.context("rules_store::list: row")?);
    }
    Ok(out)
}

/// v1.1.0 (#10837) — unconditionally fetch ALL enabled pinned rules whose
/// `namespace` is `"*"` or in `namespaces`, ordered deterministically by
/// `id ASC` (zero semantic ranking, zero top-K cutoff).
///
/// Returns an empty `Vec` on pre-v110 databases where `governance_rules` or
/// its `pinned` column does not yet exist.
///
/// # Errors
/// Propagates unexpected SQLite errors.
pub fn list_pinned_for_namespaces(conn: &Connection, namespaces: &[String]) -> Result<Vec<Rule>> {
    if !table_has_pinned_column(conn) {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT id, kind, matcher, severity, reason, namespace,
                    created_by, created_at, enabled, signature, attest_level, pinned
             FROM governance_rules
             WHERE enabled = 1 AND pinned = 1
             ORDER BY id ASC",
        )
        .context("rules_store::list_pinned_for_namespaces: prepare")?;
    let rows = stmt
        .query_map([], row_to_rule)
        .context("rules_store::list_pinned_for_namespaces: query_map")?;
    let mut out = Vec::new();
    for r in rows {
        let rule = r.context("rules_store::list_pinned_for_namespaces: row")?;
        if rule.namespace.is_empty()
            || rule.namespace == "*"
            || namespaces.iter().any(|ns| ns == &rule.namespace)
        {
            out.push(rule);
        }
    }
    Ok(out)
}

/// v1.1.0 (#10837) — format unconditionally fetched pinned rules for
/// `memory_session_start`, enforcing [`PINNED_RULES_HARD_CAP`] and surfacing
/// strict fail-closed `operator_verified` status on every entry.
#[must_use]
pub fn format_pinned_rules_for_session_start(
    rules: &[Rule],
    operator_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> (Vec<serde_json::Value>, bool, Option<String>) {
    let total = rules.len();
    let truncated = total > PINNED_RULES_HARD_CAP;
    let warning = if truncated {
        let msg = format!(
            "pinned_rules exceeded hard safety cap of {PINNED_RULES_HARD_CAP} ({total} active); truncated to first {PINNED_RULES_HARD_CAP} by id"
        );
        tracing::warn!(total, cap = PINNED_RULES_HARD_CAP, "{msg}");
        Some(msg)
    } else {
        None
    };
    let rendered = rules
        .iter()
        .take(PINNED_RULES_HARD_CAP)
        .map(|r| {
            let verified = rule_is_operator_verified(r, operator_pubkey);
            serde_json::json!({
                "id": r.id,
                "kind": r.kind,
                "matcher": r.matcher,
                "severity": r.severity,
                "reason": r.reason,
                "namespace": r.namespace,
                (crate::models::field_names::CREATED_BY): r.created_by,
                (crate::models::field_names::ATTEST_LEVEL): r.attest_level,
                (crate::models::field_names::PINNED): true,
                (crate::models::field_names::OPERATOR_VERIFIED): verified,
            })
        })
        .collect();
    (rendered, truncated, warning)
}

/// v0.7.0 SEC-2 (Cluster D, issue #767) — count of `enabled = 1`
/// rows in `governance_rules`. Used by the daemon startup path to
/// decide whether to surface the fail-OPEN error
/// (`tracing::error!`) and, when
/// `[governance] require_operator_pubkey = true`, refuse to boot.
///
/// Returns `Ok(0)` when the table is empty or the migration that
/// creates it has not yet run — the caller treats absent table as
/// "no enabled rules" rather than a hard error so a cold-start
/// daemon can complete its migration pass before the L1-6 audit
/// runs.
///
/// # Errors
///
/// Propagates SQLite errors OTHER than the "no such table" case,
/// which is mapped to `Ok(0)`.
pub fn count_enabled_rules(conn: &Connection) -> Result<i64> {
    let result = conn.query_row(
        "SELECT COUNT(*) FROM governance_rules WHERE enabled = 1",
        [],
        |row| row.get::<_, i64>(0),
    );
    match result {
        Ok(n) => Ok(n),
        Err(rusqlite::Error::SqliteFailure(_, Some(msg)))
            if msg.contains("no such table") || msg.contains("does not exist") =>
        {
            Ok(0)
        }
        Err(rusqlite::Error::SqliteFailure(_, None)) => Ok(0),
        Err(e) => Err(anyhow::Error::new(e).context("rules_store::count_enabled_rules")),
    }
}

/// Remove a rule by id. Returns `true` when a row was deleted,
/// `false` when no row matched.
///
/// # Errors
///
/// Propagates SQLite errors.
pub fn remove(conn: &Connection, id: &str) -> Result<bool> {
    let affected = conn
        .execute("DELETE FROM governance_rules WHERE id = ?1", params![id])
        .with_context(|| format!("rules_store::remove: id={id}"))?;
    Ok(affected > 0)
}

/// Remove a rule by id, emitting an operator-signed audit event to the
/// `signed_events` chain BEFORE the row is deleted — atomically within
/// a single `IMMEDIATE` transaction.
///
/// Returns `true` when a row was deleted (and an audit event emitted),
/// `false` when no row matched (no event emitted).
///
/// v0.7.0 SR — closes the unaudited/unsigned-deletion gap. A bare
/// `DELETE FROM governance_rules` (the old [`remove`] path the CLI
/// called) left no tamper-evident trace of WHICH rule was removed or
/// under whose authority, so a SQL-write gadget — or a careless
/// operator — could erase a refuse-severity rule with zero audit
/// residue. The emitted event's `payload_hash` is the SHA-256 over the
/// removed rule's [`canonical_bytes_for_signing`] and its `signature`
/// is the operator's Ed25519 signature over that hash, so an auditor
/// can both prove the deletion was operator-authorized and reconstruct
/// the removed rule's identity from the append-only chain.
///
/// Atomicity: the audit INSERT and the row DELETE share one
/// transaction. On any error the transaction rolls back, so the rule
/// row is never deleted unless its audit event was durably written
/// (and vice versa).
///
/// # Errors
///
/// Propagates SQLite errors, signing-key/serialisation errors, and
/// audit-chain INSERT errors.
pub fn remove_signed(
    conn: &Connection,
    id: &str,
    signing_key: &ed25519_dalek::SigningKey,
    operator_agent_id: &str,
) -> Result<bool> {
    use ed25519_dalek::Signer;

    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .context("rules_store::remove_signed: begin IMMEDIATE tx")?;

    let Some(rule) = get(&tx, id)? else {
        // No matching row — nothing to delete or audit. Commit the empty
        // transaction so the IMMEDIATE write-lock is released cleanly.
        tx.commit()
            .context("rules_store::remove_signed: commit empty tx")?;
        return Ok(false);
    };

    let canonical = canonical_bytes_for_signing(&rule)?;
    let payload_hash = crate::signed_events::payload_hash(&canonical);
    let signature = signing_key.sign(&payload_hash);

    let event = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: operator_agent_id.to_string(),
        event_type: crate::signed_events::event_types::GOVERNANCE_RULE_REMOVED.to_string(),
        payload_hash,
        signature: Some(signature.to_bytes().to_vec()),
        attest_level: OPERATOR_SIGNED_ATTEST_LEVEL.to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..crate::signed_events::SignedEvent::default()
    };
    let removed_anchor = crate::signed_events::append_signed_event_no_tx(&tx, &event)?;

    let affected = tx
        .execute("DELETE FROM governance_rules WHERE id = ?1", params![id])
        .with_context(|| format!("rules_store::remove_signed: delete id={id}"))?;

    // v0.9.0 §25.3 S4 (F-41) — advance the policy version in the SAME
    // transaction as the removal, so the policy surface and the rule
    // audit row commit atomically together.
    let advance_anchor = crate::governance::policy_version::append_policy_advance_no_tx(
        &tx,
        signing_key,
        operator_agent_id,
    )?;

    crate::signed_events::commit_and_emit(tx, removed_anchor.merge(advance_anchor))
        .context("rules_store::remove_signed: commit tx")?;
    Ok(affected > 0)
}

/// v0.9.0 §25.3 S3 (F-40, #1853) — operator-signed, audited rule
/// enable/disable. Clones the [`remove_signed`] shape: one
/// `BEGIN IMMEDIATE` transaction that (1) flips `enabled`, (2) signs the
/// rule's canonical bytes with `enabled` already committed to the new
/// value (the L1-6 property — the signature commits to the post-state),
/// (3) appends the operator-signed `governance.rule_enabled` /
/// `governance.rule_disabled` audit row, and (4) persists `enabled` +
/// `signature` + `attest_level = operator_signed` — ALL in the same
/// transaction. This closes the two-statement atomicity gap the CLI had
/// before (`set_enabled` then a separate `update_signature`): a disable
/// is a silent neuter of an enforcement rule, so it must be atomic and
/// tamper-evident.
///
/// Returns `true` when a row was updated, `false` when no row matched
/// (in which case the empty transaction is committed to release the
/// write-lock and NO audit event is emitted — mirrors `remove_signed`).
///
/// # Errors
///
/// Propagates SQLite errors, signing-key/serialisation errors, and
/// audit-chain INSERT errors.
pub fn set_enabled_signed(
    conn: &Connection,
    id: &str,
    enabled: bool,
    signing_key: &ed25519_dalek::SigningKey,
    operator_agent_id: &str,
) -> Result<bool> {
    use ed25519_dalek::Signer;

    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .context("rules_store::set_enabled_signed: begin IMMEDIATE tx")?;

    let Some(mut rule) = get(&tx, id)? else {
        // No matching row — nothing to flip or audit. Commit the empty
        // transaction so the IMMEDIATE write-lock is released cleanly.
        tx.commit()
            .context("rules_store::set_enabled_signed: commit empty tx")?;
        return Ok(false);
    };

    // Sign the POST-state: the canonical bytes commit to the new
    // `enabled` value, so the recorded signature verifies against the
    // row exactly as it will be persisted (the L1-6 gate property).
    rule.enabled = enabled;
    let canonical = canonical_bytes_for_signing(&rule)?;

    // Two signatures, two surfaces, one operator key:
    //   * `rule_sig` over the RAW canonical bytes goes in the
    //     `governance_rules.signature` column — this is exactly what the
    //     load-time L1-6 gate re-checks via `verify_rule_signature`
    //     (which verifies over `canonical`, not over its hash), so the
    //     enabled rule keeps passing enforcement after the flip.
    //   * `event_sig` over the `payload_hash` goes in the audit row —
    //     the `remove_signed` idiom (the chain commits to the hash).
    let rule_sig = signing_key.sign(&canonical);
    let payload_hash = crate::signed_events::payload_hash(&canonical);
    let event_sig = signing_key.sign(&payload_hash);

    let event_type = if enabled {
        crate::signed_events::event_types::GOVERNANCE_RULE_ENABLED
    } else {
        crate::signed_events::event_types::GOVERNANCE_RULE_DISABLED
    };
    let event = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: operator_agent_id.to_string(),
        event_type: event_type.to_string(),
        payload_hash,
        signature: Some(event_sig.to_bytes().to_vec()),
        attest_level: OPERATOR_SIGNED_ATTEST_LEVEL.to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..crate::signed_events::SignedEvent::default()
    };
    let toggled_anchor = crate::signed_events::append_signed_event_no_tx(&tx, &event)?;

    // Persist enabled + signature + attest_level in the SAME tx (folds
    // in what the separate `update_signature` call did before).
    tx.execute(
        "UPDATE governance_rules
             SET enabled = ?1, signature = ?2, attest_level = ?3
             WHERE id = ?4",
        params![
            i64::from(enabled),
            rule_sig.to_bytes().to_vec(),
            OPERATOR_SIGNED_ATTEST_LEVEL,
            id
        ],
    )
    .with_context(|| format!("rules_store::set_enabled_signed: id={id} enabled={enabled}"))?;

    // v0.9.0 §25.3 S4 (F-41) — advance the policy version in the SAME
    // transaction as the rule mutation, so the monotonic policy surface
    // and the rule audit row commit atomically together.
    let advance_anchor = crate::governance::policy_version::append_policy_advance_no_tx(
        &tx,
        signing_key,
        operator_agent_id,
    )?;

    crate::signed_events::commit_and_emit(tx, toggled_anchor.merge(advance_anchor))
        .context("rules_store::set_enabled_signed: commit tx")?;
    Ok(true)
}

/// v0.9.0 §25.3 S4 (F-41, #1853) — insert an operator-signed rule and
/// advance the policy version in ONE transaction. The `rule` is expected
/// to already carry its operator `signature` + `attest_level`
/// (the CLI `rules add --sign` path computes them). Used so a signed rule
/// ADD advances the monotonic policy surface atomically with the insert,
/// exactly as `remove_signed` / `set_enabled_signed` do for their
/// mutations.
///
/// # Errors
///
/// Propagates SQLite errors, canonicalisation errors, and audit-chain
/// INSERT errors.
pub fn insert_signed(
    conn: &Connection,
    rule: &Rule,
    signing_key: &ed25519_dalek::SigningKey,
    operator_agent_id: &str,
) -> Result<()> {
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .context("rules_store::insert_signed: begin IMMEDIATE tx")?;
    insert(&tx, rule)?;
    let advance_anchor = crate::governance::policy_version::append_policy_advance_no_tx(
        &tx,
        signing_key,
        operator_agent_id,
    )?;
    crate::signed_events::commit_and_emit(tx, advance_anchor)
        .context("rules_store::insert_signed: commit tx")?;
    Ok(())
}

/// Flip the `enabled` column on an existing rule. Returns `true`
/// when a row was updated, `false` when no row matched.
///
/// v0.9.0 §25.3 S3 (F-40): SUPERSEDED for production use by the audited,
/// atomic [`set_enabled_signed`] — the CLI `rules enable`/`disable` verbs
/// and every `src/` caller now route through that signed path, which
/// co-transacts the enabled flip with its operator-signed audit row
/// (closing the two-statement atomicity gap). This raw, unaudited variant
/// is retained ONLY as an internal / test-fixture primitive; no
/// production `src/` code calls it.
///
/// v1.0.0 #3430: REFUSES to flip `enabled` on an `operator_signed`
/// row. The operator signature commits to `enabled`
/// ([`canonical_bytes_for_signing`]), so an unsigned flip silently
/// invalidates it and leaves the rule INERT at load time — the exact
/// hole `governance install-defaults` fell into. Signed rows must move
/// through [`set_enabled_signed`], which re-signs the post-state in the
/// same transaction. Flipping an unsigned row (the pre-L1-6 posture, and
/// every test fixture) is unaffected.
///
/// # Errors
///
/// Propagates SQLite errors. Refuses (returns `Err`) when `id` names an
/// `operator_signed` row whose `enabled` value would change.
pub fn set_enabled(conn: &Connection, id: &str, enabled: bool) -> Result<bool> {
    if let Some(existing) = get(conn, id)?
        && existing.attest_level == ATTEST_OPERATOR_SIGNED
        && existing.enabled != enabled
    {
        anyhow::bail!(
            "rules_store::set_enabled: refusing to flip `enabled` on operator-signed rule \
             {id} without re-signing (#3430). The operator signature commits to `enabled`, \
             so this write would invalidate it and the L1-6 load gate would silently DROP \
             the rule — reported active, enforcing nothing. Route through \
             `set_enabled_signed` (CLI: `ai-memory rules enable/disable --sign`, or \
             `ai-memory governance install-defaults`)."
        );
    }
    let affected = conn
        .execute(
            "UPDATE governance_rules SET enabled = ?1 WHERE id = ?2",
            params![i64::from(enabled), id],
        )
        .with_context(|| format!("rules_store::set_enabled: id={id} enabled={enabled}"))?;
    Ok(affected > 0)
}

/// Persist an operator signature + bump `attest_level` to
/// `operator_signed` on an existing rule. Used by `ai-memory rules
/// enable --sign` / `ai-memory rules add --sign` after the CLI
/// computes the Ed25519 signature over the canonical row encoding.
///
/// # Errors
///
/// Propagates SQLite errors. Returns `false` when no row matched.
pub fn update_signature(
    conn: &Connection,
    id: &str,
    signature: &[u8],
    attest_level: &str,
) -> Result<bool> {
    let affected = conn
        .execute(
            "UPDATE governance_rules
             SET signature = ?1, attest_level = ?2
             WHERE id = ?3",
            params![signature, attest_level, id],
        )
        .with_context(|| format!("rules_store::update_signature: id={id}"))?;
    Ok(affected > 0)
}

pub(super) fn row_to_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<Rule> {
    Ok(Rule {
        id: row.get(0)?,
        kind: row.get(1)?,
        matcher: row.get(2)?,
        severity: row.get(3)?,
        reason: row.get(4)?,
        namespace: row.get(5)?,
        created_by: row.get(6)?,
        created_at: row.get(7)?,
        enabled: row.get::<_, i64>(8)? != 0,
        signature: row.get(9)?,
        attest_level: row.get(10)?,
        pinned: row.get::<_, i64>(11).unwrap_or(0) != 0,
    })
}
