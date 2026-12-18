// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::embeddings::EmbedStatus;
use crate::mcp::tools::OnConflictMode;
use crate::models::Memory;
use crate::models::field_names;

use crate::handlers::errors::{BulkRowErrorClass, classify_bulk_row_error};

/// #2594 — how many rows are handed to `Embedder::embed_batch` per call.
///
/// The whole batch in ONE call would post up to `max_page_size` (default 1000)
/// documents to a vendor endpoint in a single request; chunking keeps each
/// round trip bounded while still collapsing N single-row calls into N/100.
/// Mirrors the compiled default of the paced backfill sweep
/// (`AI_MEMORY_EMBED_BACKFILL_BATCH`, env #38) so the two vectorisation paths
/// pace identically.
pub(super) const BULK_EMBED_CHUNK: usize = 100;

/// #2588 — the `tracing` target for the one-per-call bulk summary line.
///
/// Pre-#2588 a bulk call that rejected every row emitted NOTHING at any log
/// level, so an operator correlating a lost corpus load had no server-side
/// trace at all. One line per CALL (never per row) so a 1000-row rejection
/// cannot flood the log.
pub(super) const BULK_TRACE_TARGET: &str = "bulk_create";

/// #2588 — how many per-row detail lines one call may emit before the rest are
/// suppressed.
///
/// Two obligations pull against each other here. #851 requires the FULL raw
/// detail to reach the operator log, because only the sanitized label reaches
/// the wire and an operator otherwise cannot debug at all. #2588 requires that
/// a 500-row rejection not flood the log. The resolution is a bounded prefix
/// plus the always-emitted per-call summary: the first failures carry their
/// full detail, the rest are counted rather than printed, and the summary line
/// always reports the true totals — so the log is never a lie about how many
/// rows failed, only about which of them it chose to spell out.
pub(super) const BULK_ROW_LOG_LIMIT: usize = 20;

// ---------------------------------------------------------------------------
// #2551 / #2552 — the per-row outcome ledger.
// ---------------------------------------------------------------------------

/// #2551 / #2552 / #2588 — accumulates the truthful per-row outcome of a bulk
/// write and renders the response envelope + HTTP status.
///
/// Every counter is DERIVED from an observed per-row outcome. In particular
/// `created` is never `allowed.len()` — that was exactly the #2551 defect,
/// where the handler reused `store_batch`'s input-arity id vector as a
/// persisted-row count and reported 7,912 created for 7,855 landed.
pub(super) struct BulkLedger {
    pub(super) sent: usize,
    pub(super) created: usize,
    pub(super) updated: usize,
    pub(super) errors: Vec<serde_json::Value>,
    pub(super) deduped_rows: Vec<serde_json::Value>,
    /// #2725 (CB-23) — input index → superseded (pre-existing) row id for
    /// rows that were UPDATED under an explicit overwrite `on_conflict`.
    /// A disclosure array mirroring `deduped_rows`, never a counter.
    pub(super) updated_rows: Vec<serde_json::Value>,
    pub(super) pending: Vec<serde_json::Value>,
    pub(super) warnings: Vec<&'static str>,
    /// Highest-precedence rejection class seen, for the whole-request status.
    pub(super) worst: Option<BulkRowErrorClass>,
    /// #2588 — per-row detail lines emitted so far (see `BULK_ROW_LOG_LIMIT`).
    pub(super) logged: usize,
    pub(super) embed_status: EmbedStatus,
}

impl BulkLedger {
    pub(super) fn new(sent: usize) -> Self {
        Self {
            sent,
            created: 0,
            updated: 0,
            errors: Vec::new(),
            deduped_rows: Vec::new(),
            updated_rows: Vec::new(),
            pending: Vec::new(),
            warnings: Vec::new(),
            worst: None,
            logged: 0,
            embed_status: EmbedStatus::Indexed,
        }
    }

    /// #2552 — record a per-row rejection with its INPUT INDEX, its
    /// server-authored `field`, and a machine-readable `code`.
    ///
    /// `raw` is the underlying error text; only its #851 sanitized
    /// classification reaches the wire. The full detail is logged so operators
    /// can still debug.
    pub(super) fn reject(&mut self, index: usize, field: &str, raw: &str) {
        self.reject_class(index, field, classify_bulk_row_error(raw), raw);
    }

    /// #2552 — record a rejection whose typed class the caller already knows
    /// (see [`crate::handlers::create::CreateFieldError::as_bulk_class`]).
    pub(super) fn reject_class(
        &mut self,
        index: usize,
        field: &str,
        class: BulkRowErrorClass,
        raw: &str,
    ) {
        self.logged += 1;
        if self.logged <= BULK_ROW_LOG_LIMIT {
            tracing::warn!(
                target: BULK_TRACE_TARGET,
                row = index,
                code = class.code,
                "bulk_create: row rejected: {raw}"
            );
        } else if self.logged == BULK_ROW_LOG_LIMIT + 1 {
            tracing::warn!(
                target: BULK_TRACE_TARGET,
                limit = BULK_ROW_LOG_LIMIT,
                "bulk_create: further per-row detail suppressed for this call; \
                 the summary line below carries the true totals"
            );
        }
        let mut entry = json!({
            "index": index,
            "code": class.code,
            "error": class.label,
        });
        // #2552 (security amendment) — `field` is echoed ONLY when it has the
        // server-authored slug SHAPE. `ValidationError::field` is a closed set
        // authored in `src/validate.rs`, but a shape guard at the serializer
        // means no future refactor can route caller-influenced text through
        // this channel and re-open the #851 leak class.
        if let Some(obj) = entry.as_object_mut()
            && is_server_authored_field(field)
        {
            obj.insert("field".to_string(), json!(field));
        }
        self.errors.push(entry);
        if self
            .worst
            .is_none_or(|w| status_precedence(&class) < status_precedence(&w))
        {
            self.worst = Some(class);
        }
    }

    /// #2551 — record an input row whose content was superseded, within this
    /// same request, by a LATER row sharing its `(title, namespace)`.
    pub(super) fn dedupe(&mut self, index: usize, superseded_by: usize) {
        self.deduped_rows
            .push(json!({ "index": index, (field_names::SUPERSEDED_BY): superseded_by }));
    }

    /// #2725 (CB-23) — record an input row that REPLACED a pre-existing stored
    /// row under an explicit overwrite `on_conflict` (`merge`). `superseded_by`
    /// is the stored id whose content was overwritten (never rewritten by the
    /// conflict arm, so it is the pre-existing row's id). Mirrors the
    /// `deduped_rows[]` disclosure shape; a disclosure only, not a counter.
    pub(super) fn updated_row(&mut self, index: usize, superseded_by: &str) {
        self.updated_rows
            .push(json!({ "index": index, (field_names::SUPERSEDED_BY): superseded_by }));
    }

    /// #2725 (CB-23) — record a row REJECTED because its `(title, namespace)`
    /// collides with a PRE-EXISTING stored row under the default
    /// `on_conflict=error`. Echoes the `existing_id` (as single-create's 409
    /// does) so a loader can reconcile without a second lookup. Classified as
    /// `CONFLICT` so it participates in the dominant-cause status precedence.
    pub(super) fn reject_conflict(&mut self, index: usize, existing_id: &str) {
        let class = crate::handlers::errors::BulkRowErrorClass {
            code: crate::errors::error_codes::CONFLICT,
            label: "conflict: already exists",
            status: StatusCode::CONFLICT,
            retryable: false,
        };
        self.reject_class(
            index,
            "",
            class,
            &format!(
                "on_conflict=error: (title, namespace) collides with existing row {existing_id}"
            ),
        );
        if let Some(entry) = self.errors.last_mut().and_then(|e| e.as_object_mut()) {
            entry.insert(field_names::EXISTING_ID.to_string(), json!(existing_id));
        }
    }

    /// Record a post-commit replication failure. The row IS durable locally,
    /// so this is a WARNING, never a rejection (see the module docs).
    pub(super) fn warn(&mut self, raw: &str) {
        let class = classify_bulk_row_error(raw);
        tracing::warn!(target: BULK_TRACE_TARGET, "bulk_create: {raw}");
        if !self.warnings.contains(&class.label) {
            self.warnings.push(class.label);
        }
    }

    pub(super) fn deduped(&self) -> usize {
        self.deduped_rows.len()
    }

    pub(super) fn rejected(&self) -> usize {
        self.errors.len()
    }

    /// Rows this call durably wrote (inserted + upserted).
    pub(super) fn persisted(&self) -> usize {
        self.created + self.updated
    }

    /// #2588 — the whole-request HTTP status.
    ///
    /// * every input row landed as its own distinct row -> `200 OK`
    /// * NOTHING persisted and rows were rejected -> the dominant cause's
    ///   typed status (`429` quota / `503` replication / `500` internal /
    ///   `403` governance / `409` conflict / `400` validation). Pre-#2588 this
    ///   returned `200` with `created: 0` — 31,000 rows were lost behind it.
    /// * every row queued for governance approval -> `202 ACCEPTED`, matching
    ///   the single-create `Pending` contract
    /// * anything else (a genuinely PARTIAL application) -> `207 Multi-Status`
    ///
    /// 207 is deliberately 2xx: the batch is not idempotent for rows whose
    /// title the substrate rewrote, so a 4xx on a partial fill would arm
    /// retry middleware to replay writes that already landed.
    pub(super) fn status(&self) -> StatusCode {
        if self.rejected() == 0 && self.deduped() == 0 && self.pending.is_empty() {
            return StatusCode::OK;
        }
        if self.persisted() == 0 && self.pending.is_empty() {
            return self
                .worst
                .map_or(StatusCode::INTERNAL_SERVER_ERROR, |c| c.status);
        }
        if self.persisted() == 0 && self.rejected() == 0 && self.deduped() == 0 {
            return StatusCode::ACCEPTED;
        }
        StatusCode::MULTI_STATUS
    }

    pub(super) fn into_response(self) -> axum::response::Response {
        let status = self.status();
        let (deduped, rejected) = (self.deduped(), self.rejected());
        // #2588 — ALWAYS emitted when the batch did not fully apply, and
        // never suppressed: it is the one line an operator correlating a lost
        // corpus load can rely on. Pre-#2588 a call that rejected every row
        // logged nothing at any level.
        if status != StatusCode::OK {
            // #2588 item 3 — ONE structured summary line per call.
            tracing::warn!(
                target: BULK_TRACE_TARGET,
                sent = self.sent,
                created = self.created,
                updated = self.updated,
                deduped,
                rejected,
                pending = self.pending.len(),
                status = status.as_u16(),
                dominant_cause = self.worst.map_or("", |c| c.code),
                "bulk_create: batch did not fully apply",
            );
        }
        let mut body = json!({
            "sent": self.sent,
            // #2551 — rows this call INSERTED. Pre-#2551 this field carried
            // the number of rows SENT, which is why 7,912 was reported for
            // 7,855 landed.
            "created": self.created,
            "updated": self.updated,
            "deduped": deduped,
            "rejected": rejected,
            "errors": self.errors,
            // #2551 — emitted on BOTH backends. The sqlite branch historically
            // omitted `pending` entirely, so the same batch produced a
            // different envelope shape per backend.
            "pending": self.pending,
        });
        if let Some(obj) = body.as_object_mut() {
            if !self.deduped_rows.is_empty() {
                obj.insert("deduped_rows".to_string(), json!(self.deduped_rows));
            }
            // #2725 (CB-23) — input index → superseded id for rows updated
            // under an explicit overwrite `on_conflict`.
            if !self.updated_rows.is_empty() {
                obj.insert("updated_rows".to_string(), json!(self.updated_rows));
            }
            if !self.warnings.is_empty() {
                obj.insert("warnings".to_string(), json!(self.warnings));
            }
            // #2594 — the bulk envelope now carries the same embed truthfulness
            // the single-create response has always carried, so a caller can
            // tell that a stored row is not yet semantically recallable.
            if self.embed_status.is_degraded() {
                obj.insert(
                    "embed_status".to_string(),
                    json!(self.embed_status.as_str()),
                );
                let reason = self.embed_status.reason();
                if !reason.is_empty() {
                    obj.insert("embed_status_reason".to_string(), json!(reason));
                }
            }
        }
        (status, Json(body)).into_response()
    }
}

/// #2552 — shape guard for the echoed `field` attribution (see
/// [`BulkLedger::reject`]).
pub(super) fn is_server_authored_field(field: &str) -> bool {
    !field.is_empty()
        && field.len() <= 64
        && field
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.')
}

/// #2588 — rejection-cause precedence for the whole-request status when
/// NOTHING was persisted. LOWER wins.
///
/// A count-majority "dominant cause" is unsound: 300 quota-rejected rows plus
/// 200 invalid rows would report `400`, telling a fleet loader "never retry"
/// and permanently dropping the 300 rows that were merely throttled. RETRYABLE
/// causes therefore outrank permanent ones unconditionally.
pub(super) fn status_precedence(class: &BulkRowErrorClass) -> u8 {
    use crate::errors::error_codes as codes;
    match class.code {
        codes::QUOTA_EXCEEDED => 0,
        codes::REPLICATION_UNAVAILABLE => 1,
        codes::INTERNAL_ERROR => 2,
        codes::GOVERNANCE_REFUSED | codes::AGENT_ID_MISMATCH => 3,
        codes::CONFLICT => 4,
        codes::NOT_FOUND => 5,
        _ => 6,
    }
}

// ---------------------------------------------------------------------------
// #2551 — persisted-row classification.
// ---------------------------------------------------------------------------

/// One input row that cleared every pre-write gate and was handed to the
/// persist stage.
pub(super) struct PreparedRow {
    /// Position in the caller's submitted array — the only handle a fleet
    /// loader has to correlate an outcome back to its source record (#2552).
    pub(super) index: usize,
    pub(super) mem: Memory,
    /// #1919 — per-row attestation fields, captured before `mem` is built.
    pub(super) signature: Option<String>,
    pub(super) signed_created_at: Option<String>,
    /// #2594 — the vector computed for this row before any DB lock was taken.
    pub(super) embedding: Option<Vec<f32>>,
    /// #2725 (CB-23) — the per-row pre-existing-collision disposition, parsed
    /// once in stage 1 from `body.on_conflict` (default `error`), resolved
    /// against the live DB in the persist stage.
    pub(super) on_conflict: OnConflictMode,
}

/// #2551 — classify persisted rows into created / updated / deduped.
///
/// `outcomes` is `(input_index, minted_id, returned_id)` in SUBMISSION ORDER.
///
/// Both backends omit `id` from their `ON CONFLICT DO UPDATE SET` list
/// (`src/store/postgres.rs` `store_batch`; `src/storage/mod.rs` `insert`), so
/// `RETURNING id` yields the PRE-EXISTING row's id on a conflict and the
/// freshly-minted `Uuid::new_v4()` on a true insert. `returned == minted` is
/// therefore an exact, zero-round-trip insert-vs-update discriminator.
///
/// Rows that share a returned id were collapsed by the upsert. The persist
/// funnels keep the LAST occurrence of each `(title, namespace)` — postgres by
/// explicit pre-INSERT dedup, sqlite by sequential upsert — so the last input
/// position in a group is the one whose content is durable and every earlier
/// position is DEDUPED. The grouping key is the RETURNED ID, never a
/// recomputed `(title, namespace)`: both funnels may rewrite `title` (secret
/// screening / redaction) before the dedup key is taken, so a handler-side key
/// recomputation would silently drift from the SAL.
pub(super) fn classify_persisted(outcomes: &[(usize, String, String)], ledger: &mut BulkLedger) {
    // Group input positions by the id the persist stage actually returned,
    // preserving submission order within each group.
    let mut order: Vec<&str> = Vec::new();
    let mut groups: std::collections::HashMap<&str, Vec<usize>> = std::collections::HashMap::new();
    // At most ONE input row can have minted the surviving id, so a single
    // flag per group answers "did THIS call create the row?".
    let mut minted_here: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (idx, minted, returned) in outcomes {
        let key = returned.as_str();
        groups
            .entry(key)
            .or_insert_with(|| {
                order.push(key);
                Vec::new()
            })
            .push(*idx);
        if minted == returned {
            minted_here.insert(key);
        }
    }
    for returned in order {
        let members = &groups[returned];
        let created = minted_here.contains(returned);
        if created {
            ledger.created += 1;
        } else {
            ledger.updated += 1;
        }
        if let Some((&survivor, superseded)) = members.split_last() {
            for &idx in superseded {
                ledger.dedupe(idx, survivor);
            }
            // #2725 (CB-23) — a group whose returned id was NOT minted by any
            // of its members upserted onto a PRE-EXISTING stored row, so the
            // survivor's content REPLACED it. `returned` is that pre-existing
            // row's id (the conflict arm never rewrites `id`). Reachable only
            // under an explicit overwrite `on_conflict` (`merge`); the default
            // `error` rejects a pre-existing collision BEFORE it reaches the
            // persist stage, so an updated group never carries a default row.
            if !created {
                ledger.updated_row(survivor, returned);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// #2594 — embed-before-lock for the whole batch.
// ---------------------------------------------------------------------------

/// Shared quota byte-count: `title + content + serialized metadata`, the same
/// shape the MCP and single-create paths use so cross-path totals stay
/// coherent.
pub(super) fn memory_quota_bytes(mem: &Memory) -> i64 {
    i64::try_from(
        mem.title.len()
            + mem.content.len()
            + serde_json::to_string(&mem.metadata)
                .map(|s| s.len())
                .unwrap_or(0),
    )
    .unwrap_or(i64::MAX)
}
