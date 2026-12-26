// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Signed and governance record-class staging stages.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use super::types::ImportReport;
use crate::portability::emit::ExportEnvelope;

pub(super) fn apply_signed_events(
    conn: &Connection,
    env: &ExportEnvelope,
    report: &mut ImportReport,
) -> Result<()> {
    // (3) signed_events — RAW (byte-preserve prev_hash/sequence/cause_hash).
    for dto in &env.signed_events {
        let ev: crate::signed_events::SignedEvent = dto.clone().into();
        // #10074 (S-2) — a restore carries its one cutoff row byte-for-byte
        // (standard 4), but never a SECOND cutoff row next to a different one.
        if ev.event_type == crate::signed_events::LEGACY_CUTOFF_EVENT_TYPE {
            let other: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM signed_events \
                     WHERE event_type = ?1 AND id <> ?2)",
                    params![crate::signed_events::LEGACY_CUTOFF_EVENT_TYPE, ev.id],
                    |r| r.get(0),
                )
                .with_context(|| format!("import: cutoff probe for signed_event {}", ev.id))?;
            if other {
                anyhow::bail!(
                    "import signed_event {} (sequence {}): a different legacy cutoff row \
                     already exists; refusing a second cutoff",
                    ev.id,
                    ev.sequence
                );
            }
        }
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO signed_events \
                    (id, agent_id, event_type, payload_hash, signature, attest_level, \
                     timestamp, prev_hash, sequence, cause_hash, key_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    ev.id,
                    ev.agent_id,
                    ev.event_type,
                    ev.payload_hash,
                    ev.signature,
                    ev.attest_level,
                    ev.timestamp,
                    ev.prev_hash,
                    ev.sequence,
                    ev.cause_hash,
                    ev.key_id,
                ],
            )
            .with_context(|| format!("import signed_event {}", ev.id))?;
        // #2209 — an `OR IGNORE` that IGNORED is legitimate ONLY for an
        // idempotent re-import (the surviving row is byte-identical). An
        // ignore caused by a DIFFERENT surviving row at this id — or by the
        // `idx_signed_events_sequence` UNIQUE index when a different row
        // already occupies this sequence (a non-empty-destination chain
        // merge) — would SILENTLY DROP part of the bundle's signed spine
        // while the destination's own clean chain still passed the
        // re-verify: exactly the silent-spine-drop class #2006 exists to
        // kill. Refuse instead.
        if n == 0 {
            let identical: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM signed_events \
                     WHERE id = ?1 AND agent_id = ?2 AND event_type = ?3 \
                       AND payload_hash = ?4 AND signature IS ?5 AND attest_level = ?6 \
                       AND timestamp = ?7 AND prev_hash = ?8 AND sequence = ?9 \
                       AND cause_hash IS ?10 AND key_id IS ?11)",
                    params![
                        ev.id,
                        ev.agent_id,
                        ev.event_type,
                        ev.payload_hash,
                        ev.signature,
                        ev.attest_level,
                        ev.timestamp,
                        ev.prev_hash,
                        ev.sequence,
                        ev.cause_hash,
                        ev.key_id,
                    ],
                    |r| r.get(0),
                )
                .with_context(|| format!("import: identity probe for signed_event {}", ev.id))?;
            if !identical {
                anyhow::bail!(
                    "import signed_event {} (sequence {}): a DIFFERENT row already occupies \
                     this id/sequence in the destination — the bundle's audit chain forks the \
                     destination's; refusing rather than silently dropping part of the signed \
                     spine",
                    ev.id,
                    ev.sequence
                );
            }
        }
        report.signed_events += 1;
    }
    Ok(())
}

pub(super) fn apply_memory_revisions(
    conn: &Connection,
    env: &ExportEnvelope,
    report: &mut ImportReport,
) -> Result<()> {
    // (4) memory_revisions — RAW (byte-preserve prev_hash/sequence). A DTO that
    // fails to reconstruct (an unknown `kind` slug) is a MALFORMED bundle →
    // fatal (the whole import rolls back), never a silent skip.
    for dto in &env.memory_revisions {
        let row = dto
            .clone()
            .try_into_domain()
            .with_context(|| format!("import memory_revision {}", dto.id))?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO memory_revisions \
                    (id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
                     signature, prev_hash, sequence) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    row.leaf.id,
                    row.leaf.memory_id,
                    row.leaf.kind.as_str(),
                    row.leaf.prior_version,
                    row.leaf.namespace,
                    row.leaf.agent_id,
                    row.leaf.created_at,
                    row.leaf.signature,
                    row.prev_hash,
                    row.sequence,
                ],
            )
            .with_context(|| format!("import memory_revision {}", row.leaf.id))?;
        // #2209 — same identical-or-refuse discipline as the signed_events
        // loop: an ignore from the `idx_memory_revisions_sequence` UNIQUE
        // index (a foreign chain merged into a non-empty destination) or a
        // same-id-different-bytes row is a FORK; silently keeping the
        // destination row while counting the bundle row as imported would
        // silently drop part of the revisions spine.
        if n == 0 {
            let identical: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM memory_revisions \
                     WHERE id = ?1 AND memory_id = ?2 AND kind = ?3 \
                       AND prior_version IS ?4 AND namespace = ?5 AND agent_id IS ?6 \
                       AND created_at = ?7 AND signature IS ?8 AND prev_hash = ?9 \
                       AND sequence = ?10)",
                    params![
                        row.leaf.id,
                        row.leaf.memory_id,
                        row.leaf.kind.as_str(),
                        row.leaf.prior_version,
                        row.leaf.namespace,
                        row.leaf.agent_id,
                        row.leaf.created_at,
                        row.leaf.signature,
                        row.prev_hash,
                        row.sequence,
                    ],
                    |r| r.get(0),
                )
                .with_context(|| {
                    format!("import: identity probe for memory_revision {}", row.leaf.id)
                })?;
            if !identical {
                anyhow::bail!(
                    "import memory_revision {} (sequence {}): a DIFFERENT row already occupies \
                     this id/sequence in the destination — the bundle's revision chain forks \
                     the destination's; refusing rather than silently dropping part of the \
                     revisions spine",
                    row.leaf.id,
                    row.sequence
                );
            }
        }
        report.memory_revisions += 1;
    }
    Ok(())
}

pub(super) fn apply_agent_lineage(
    conn: &Connection,
    env: &ExportEnvelope,
    report: &mut ImportReport,
) -> Result<()> {
    // (5) agent_lineage — RAW, byte-preserved. `record_bytes` (NOT NULL) is
    // recomputed BYTE-IDENTICALLY via the record's own canonical-CBOR encoder;
    // the ORIGINAL detached signature crosses verbatim; the succession
    // witnesses already rode the `signed_events` array (step 3), so the importer
    // NEVER re-witnesses or re-signs. A DTO that fails to reconstruct (an
    // unknown `reason`/`custody_class` slug) is a MALFORMED bundle → fatal.
    for dto in &env.agent_lineage {
        let export = dto
            .clone()
            .try_into_domain()
            .with_context(|| format!("import agent_lineage for {}", dto.agent_id))?;
        let record = &export.record;
        let record_bytes = record
            .canonical_bytes()
            .with_context(|| format!("import: canonicalising lineage for {}", record.agent_id))?;
        conn.execute(
            "INSERT OR IGNORE INTO agent_lineage \
                (agent_id, epoch, reason, predecessor_pubkey, successor_pubkey, \
                 recovery_pubkey, not_before, prev_record_hash, signature, \
                 record_bytes, created_at, custody_class, suspected_compromise_from_seq, \
                 guardian_set_id, recovery_threshold) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                record.agent_id,
                i64::try_from(record.epoch).context("import: agent_lineage epoch exceeds i64")?,
                record.reason.as_str(),
                record.predecessor_pubkey_b64,
                record.successor_pubkey_b64,
                record.recovery_pubkey_b64,
                record.not_before,
                record.prev_record_hash,
                export.signature,
                record_bytes,
                // `created_at` is an un-verified local stamp (not in the signed
                // body / not exported); anchor it to the record's own
                // `not_before` so the import is deterministic + byte-stable.
                record.not_before,
                record.custody_class.as_str(),
                record
                    .suspected_compromise_from_seq
                    .map(|s| i64::try_from(s).unwrap_or(i64::MAX)),
                record.guardian_set_id.as_deref(),
                record
                    .recovery_threshold
                    .map(|m| i64::try_from(m).unwrap_or(i64::MAX)),
            ],
        )
        .with_context(|| {
            format!(
                "import agent_lineage {} epoch {}",
                record.agent_id, record.epoch
            )
        })?;
        // #2209 — identical-or-refuse on the `(agent_id, epoch)` composite
        // PK (the C5 anti-equivocation constraint): an ignore whose
        // surviving row differs from the bundle's record is EQUIVOCATION —
        // two different succession records claiming the same epoch. The
        // canonical `record_bytes` + detached signature pin the whole
        // record, so one byte-comparison covers every signed field.
        {
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM agent_lineage \
                     WHERE agent_id = ?1 AND epoch = ?2 \
                       AND record_bytes = ?3 AND signature = ?4",
                    params![
                        record.agent_id,
                        i64::try_from(record.epoch)
                            .context("import: agent_lineage epoch exceeds i64")?,
                        record_bytes,
                        export.signature,
                    ],
                    |r| r.get(0),
                )
                .with_context(|| {
                    format!(
                        "import: identity probe for agent_lineage {}",
                        record.agent_id
                    )
                })?;
            if n == 0 {
                anyhow::bail!(
                    "import agent_lineage {} epoch {}: a DIFFERENT succession record already \
                     occupies this (agent_id, epoch) in the destination (equivocation) — \
                     refusing rather than silently dropping the bundle's lineage record",
                    record.agent_id,
                    record.epoch
                );
            }
        }
        report.agent_lineage += 1;
    }
    Ok(())
}

pub(super) fn apply_model_attestations(
    conn: &Connection,
    env: &ExportEnvelope,
    report: &mut ImportReport,
) -> Result<()> {
    // (6) model_attestations — RAW (write-once TOFU; preserve verbatim).
    for dto in &env.model_attestations {
        let m: crate::storage::model_attest::ModelAttestation = dto.clone().into();
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO model_attestations \
                (id, provider, model_ref, model_digest, model_family, attest_level, \
                 agent_id, signature, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    m.id,
                    m.provider,
                    m.model_ref,
                    m.model_digest,
                    m.model_family,
                    m.attest_level,
                    m.agent_id,
                    m.signature,
                    m.created_at,
                ],
            )
            .with_context(|| format!("import model_attestation {}", m.id))?;
        // #3149 — same discarded-`n` defect as the tombstone lane, and this
        // table has TWO suppressing constraints: the `id` PK and
        // `UNIQUE (provider, model_ref, model_family, agent_id)`. A divergent
        // TOFU attestation (the same model pinned to a DIFFERENT digest /
        // attest_level / signature) is exactly what write-once TOFU exists to
        // surface, so the probe matches on EVERY column: byte-identical ⇒
        // idempotent; anything else ⇒ REFUSE rather than report a pin that did
        // not land.
        if n == 0 {
            let identical: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM model_attestations \
                     WHERE id = ?1 AND provider = ?2 AND model_ref = ?3 \
                       AND model_digest IS ?4 AND model_family = ?5 AND attest_level = ?6 \
                       AND agent_id = ?7 AND signature IS ?8 AND created_at = ?9)",
                    params![
                        m.id,
                        m.provider,
                        m.model_ref,
                        m.model_digest,
                        m.model_family,
                        m.attest_level,
                        m.agent_id,
                        m.signature,
                        m.created_at,
                    ],
                    |r| r.get(0),
                )
                .with_context(|| {
                    format!("import: identity probe for model_attestation {}", m.id)
                })?;
            if !identical {
                anyhow::bail!(
                    "import model_attestation {} ({} {}): the INSERT was suppressed and the \
                     destination does NOT hold a byte-identical pin — a DIFFERENT attestation \
                     occupies this id or this (provider, model_ref, model_family, agent_id) \
                     TOFU pin, or a table constraint rejected the row. Refusing rather than \
                     silently dropping the bundle's pin while reporting it as staged",
                    m.id,
                    m.provider,
                    m.model_ref
                );
            }
            report.idempotent_rows_already_present += 1;
        }
        report.model_attestations += n;
    }
    Ok(())
}

pub(super) fn apply_governance_rules(
    conn: &Connection,
    env: &ExportEnvelope,
    report: &mut ImportReport,
) -> Result<()> {
    // (7) governance_rules — verify-or-drop (L3). An operator-signed rule whose
    // signature does not verify against the enrolled operator key is DROPPED
    // (counted + WARN), never silently trusted — this is a deliberate trust
    // decision on advisory policy, not memory-text data-loss. RAW
    // `INSERT OR IGNORE` (not `rules_store::insert`, a plain INSERT) is idempotent
    // on the id PK, so re-importing the substrate's default L1-6 rules that the
    // destination ALSO seeds at `db::open` is a byte-preserving no-op rather than
    // a UNIQUE-constraint abort; the count reflects rows actually added.
    let operator_pubkey = crate::governance::rules_store::resolve_operator_pubkey();
    for dto in &env.governance_rules {
        let rule: crate::governance::rules_store::Rule = dto.clone().into();
        if rule.signature.is_some()
            && let Some(pk) = operator_pubkey.as_ref()
            && crate::governance::rules_store::verify_rule_signature(&rule, pk).is_err()
        {
            report.governance_rejected += 1;
            report.warnings.push(format!(
                "governance rule {} dropped: operator signature did not verify",
                rule.id
            ));
            continue;
        }
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO governance_rules \
                    (id, kind, matcher, severity, reason, namespace, \
                     created_by, created_at, enabled, signature, attest_level) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    rule.id,
                    rule.kind,
                    rule.matcher,
                    rule.severity,
                    rule.reason,
                    rule.namespace,
                    rule.created_by,
                    rule.created_at,
                    rule.enabled,
                    rule.signature,
                    rule.attest_level,
                ],
            )
            .with_context(|| format!("import governance rule {}", rule.id))?;
        report.governance_rules += n;
    }
    Ok(())
}
