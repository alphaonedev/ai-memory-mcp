// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v0.7.0 recursive-learning Task 5/8 — append a
    /// `reflection.depth_exceeded` row to `signed_events` for an
    /// in-flight cap refusal on the Postgres backend.
    ///
    /// Mirrors the SQLite `db::emit_reflection_depth_exceeded_audit`
    /// helper byte-for-byte (the canonical-CBOR encoding lives in
    /// `db::canonical_cbor_reflection_depth_exceeded` and is shared
    /// across both substrates so the `payload_hash` round-trips).
    /// Best-effort: audit-write failure is logged but does NOT crater
    /// the refusal path.
    pub(super) async fn emit_reflection_depth_exceeded_audit(
        &self,
        agent_id: &str,
        attempted: u32,
        cap: u32,
        namespace: &str,
        source_ids: &[String],
        proposed_title: &str,
        peer_origin: Option<&str>,
    ) {
        let created_at_dt = Utc::now();
        let created_at = created_at_dt.to_rfc3339();
        let cbor = match ai_memory_sal::sal_reflect::canonical_cbor_reflection_depth_exceeded(
            agent_id,
            attempted,
            cap,
            namespace,
            source_ids,
            proposed_title,
            &created_at,
            peer_origin,
        ) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(
                    target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                    agent_id, attempted, cap, namespace,
                    "failed to encode canonical CBOR for reflection_depth_exceeded audit: {e}"
                );
                return;
            }
        };
        let id = uuid::Uuid::new_v4().to_string();
        let payload_hash = ai_memory_security::signed_events::payload_hash(&cbor);
        // v0.7.0 L2-2 — distinguish the audit row's `event_type` so
        // operators can filter cross-peer refusals from local-only
        // refusals without re-decoding the CBOR payload. Mirrors the
        // SQLite parity path.
        let event_type = if peer_origin.is_some() {
            "reflection.depth_exceeded.cross_peer"
        } else {
            "reflection.depth_exceeded"
        };
        // v34 (#698 V-4 closeout) — compute the cross-row chain
        // (prev_hash, sequence) and INSERT all in one transaction so
        // the read MAX(sequence) → INSERT race is closed against a
        // ROLLBACK. v1.0.0 #3527 — against a CONCURRENT appender it is
        // closed by re-deriving the sequence (see `chain_append`); the
        // UNIQUE INDEX on `sequence` still makes a silent chain break
        // impossible, it is simply no longer the caller's problem.
        let insert_row = PgSignedEventInsert {
            id: &id,
            agent_id,
            event_type,
            payload_hash: &payload_hash,
            signature: None,
            attest_level: ai_memory_core::models::AttestLevel::Unsigned.as_str(),
            timestamp: created_at_dt,
            // v73: no triggering cause bound on this path yet (additive).
            cause_hash: None,
        };
        if let Err(e) = pg_append_signed_event_with_chain(&self.pool, insert_row).await {
            tracing::warn!(
                target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                agent_id, attempted, cap, namespace,
                "failed to append reflection_depth_exceeded audit row: {e}"
            );
        }
    }

    /// v0.9.0 §25.3 S2 (D3-021, #1767) — postgres twin of
    /// `db::run_decorrelation_write_gate`. Compiled default ADVISORY at v1.0.0
    /// (#1952; this write-gate is only consulted under opt-in `enforce`). Corpus =
    /// reflection-kind memories in `target_namespace` read by a DIRECT
    /// namespace-scoped SQL query (never recall); attested families use
    /// the shared S1 candidate + a postgres `model_attestations` row
    /// existence check, so the forgery gate (stamp without a backing row
    /// → CLAIMED) holds identically to sqlite.
    pub(super) async fn decorrelation_write_gate_pg(
        &self,
        target_namespace: &str,
        incoming_metadata: &serde_json::Value,
        agent_id: &str,
        proposed_title: &str,
        source_ids: &[String],
    ) -> Result<(), ai_memory_sal::sal_reflect::ReflectError> {
        use ai_memory_sal::sal_reflect::decorrelation_quorum::{
            WriteGateAction, decorrelation_write_action, evaluate_write_quorum,
        };

        let mode = ai_memory_security::config::reflect_decorrelation_mode();
        if !mode.is_active() {
            return Ok(());
        }
        let quorum_n = ai_memory_security::config::reflect_decorrelation_quorum_n();

        // #2028 (sqlite-twin parity of `db::run_decorrelation_write_gate`) —
        // Full corpus size is an UNCAPPED `COUNT(*)`; it only feeds the
        // advisory-message denominator and must reflect the true corpus size,
        // not the scan window.
        let total_reflections: usize = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM memories \
             WHERE namespace = $1 AND memory_kind = 'reflection'",
        )
        .bind(target_namespace)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            ai_memory_sal::sal_reflect::ReflectError::Database(
                to_store_err("decorrelation count", e).to_string(),
            )
        })?
        .try_into()
        .unwrap_or(usize::MAX);

        // #2028 — Scan the ATTESTED-CANDIDATE set, NOT the whole corpus. Only a
        // row carrying the loader-observed attest marker can EVER resolve an
        // attested family, so marker-filtering is the security-correct
        // population. The prior unordered `LIMIT LIST_MAX_LIMIT` over the FULL
        // corpus could push attested rows outside the window whenever a
        // namespace held more than `LIST_MAX_LIMIT` CLAIMED reflections —
        // undercounting `attested_rows` below `MIN_REFLECTIONS_FLOOR` so an
        // attested monoculture silently PROCEEDED instead of being REFUSED under
        // `enforce`. `LIST_MAX_LIMIT` still caps the hot-path scan and is
        // security-safe (more candidates only push toward Refuse). The per-row
        // `pg_model_family_row_exists` still applies the forgery gate.
        let attest_path = ai_memory_security::identity::META_KEY_MODEL_FAMILY_ATTEST;
        let scan_limit =
            i64::try_from(ai_memory_core::models::vocab::LIST_MAX_LIMIT).unwrap_or(i64::MAX);
        let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
            "SELECT metadata FROM memories \
             WHERE namespace = $1 AND memory_kind = 'reflection' \
               AND metadata->>$2 = $3 \
             LIMIT $4",
        )
        .bind(target_namespace)
        .bind(attest_path)
        .bind(ai_memory_security::identity::ATTEST_MODEL_LOADER_OBSERVED)
        .bind(scan_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            ai_memory_sal::sal_reflect::ReflectError::Database(
                to_store_err("decorrelation corpus", e).to_string(),
            )
        })?;

        let mut corpus_attested: Vec<String> = Vec::new();
        for (meta,) in &rows {
            if let Some(fam) = ai_memory_sal::sal_reflect::attested_family_candidate(meta) {
                if self.pg_model_family_row_exists(&fam).await? {
                    corpus_attested.push(fam);
                }
            }
        }

        let incoming =
            match ai_memory_sal::sal_reflect::attested_family_candidate(incoming_metadata) {
                Some(fam) if self.pg_model_family_row_exists(&fam).await? => Some(fam),
                _ => None,
            };

        let outcome = evaluate_write_quorum(&corpus_attested, incoming.as_deref(), quorum_n);
        match decorrelation_write_action(mode, &outcome, quorum_n, total_reflections) {
            WriteGateAction::Proceed => Ok(()),
            WriteGateAction::Advise(detail) => {
                tracing::warn!(target: "reflection.decorrelation.advisory", namespace = %target_namespace, "{detail}");
                Ok(())
            }
            WriteGateAction::Refuse {
                distinct_attested_families,
                attested_rows,
            } => {
                self.emit_reflection_decorrelation_refused_audit(
                    agent_id,
                    target_namespace,
                    distinct_attested_families,
                    attested_rows,
                    quorum_n,
                    proposed_title,
                    source_ids,
                )
                .await;
                Err(
                    ai_memory_sal::sal_reflect::ReflectError::DecorrelationRefused {
                        distinct_attested_families,
                        attested_rows,
                        quorum_n,
                        namespace: target_namespace.to_string(),
                    },
                )
            }
        }
    }

    /// `true` when at least one `model_attestations` row exists for
    /// `model_family` on this postgres backend.
    pub(super) async fn pg_model_family_row_exists(
        &self,
        model_family: &str,
    ) -> Result<bool, ai_memory_sal::sal_reflect::ReflectError> {
        let found: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM model_attestations WHERE model_family = $1 LIMIT 1")
                .bind(model_family)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    ai_memory_sal::sal_reflect::ReflectError::Database(
                        to_store_err("model_attestations probe", e).to_string(),
                    )
                })?;
        Ok(found.is_some())
    }

    /// v0.9.0 §25.3 S2 (D3-021, #1767) — append a signed
    /// `reflection.decorrelation_refused` row to `signed_events`
    /// (postgres twin of `db::emit_reflection_decorrelation_refused_audit`,
    /// sharing the same canonical-CBOR encoder). Best-effort.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn emit_reflection_decorrelation_refused_audit(
        &self,
        agent_id: &str,
        namespace: &str,
        distinct_attested_families: usize,
        attested_rows: usize,
        quorum_n: usize,
        proposed_title: &str,
        source_ids: &[String],
    ) {
        let created_at_dt = Utc::now();
        let created_at = created_at_dt.to_rfc3339();
        let cbor = match ai_memory_sal::sal_reflect::canonical_cbor_reflection_decorrelation_refused(
            agent_id,
            namespace,
            distinct_attested_families as u64,
            attested_rows as u64,
            quorum_n as u64,
            source_ids,
            proposed_title,
            &created_at,
        ) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(
                    target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                    agent_id, namespace,
                    "failed to encode canonical CBOR for reflection_decorrelation_refused audit: {e}"
                );
                return;
            }
        };
        let id = uuid::Uuid::new_v4().to_string();
        let payload_hash = ai_memory_security::signed_events::payload_hash(&cbor);
        let insert_row = PgSignedEventInsert {
            id: &id,
            agent_id,
            event_type:
                ai_memory_security::signed_events::event_types::REFLECTION_DECORRELATION_REFUSED,
            payload_hash: &payload_hash,
            signature: None,
            attest_level: ai_memory_core::models::AttestLevel::Unsigned.as_str(),
            timestamp: created_at_dt,
            cause_hash: None,
        };
        if let Err(e) = pg_append_signed_event_with_chain(&self.pool, insert_row).await {
            tracing::warn!(
                target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                agent_id, namespace,
                "failed to append reflection_decorrelation_refused audit row: {e}"
            );
        }
    }

    /// v1.0.0 V08-PE-3 (#1937) — append a signed `process.spawn_audited` row
    /// to `signed_events` on the postgres backend (the backend-parity twin of
    /// the sqlite `crate::spawn_audit::emit_spawn_audit`). Builds the row from
    /// the SAME [`crate::spawn_audit::spawn_audit_payload_hash`] pre-image
    /// (argv0 + caller, secret-free) and the SAME `with_daemon_signature`
    /// idiom, so the row persists + verifies identically on both backends
    /// (K3 parity). Best-effort: a failure is WARN-logged and swallowed — the
    /// spawn is never blocked on the audit (M-PANIC-IS-STOP).
    pub async fn emit_spawn_audit(&self, argv0: &str, caller: &str) {
        let ts = Utc::now();
        let event = ai_memory_security::signed_events::with_daemon_signature(
            ai_memory_security::spawn_audit::spawn_audit_payload_hash(argv0, caller),
            ai_memory_security::identity::sentinels::DAEMON_PRINCIPAL.to_string(),
            ai_memory_security::signed_events::event_types::PROCESS_SPAWN_AUDITED.to_string(),
            ts.to_rfc3339(),
            None,
        );
        let insert_row = PgSignedEventInsert {
            id: &event.id,
            agent_id: &event.agent_id,
            event_type: &event.event_type,
            payload_hash: &event.payload_hash,
            signature: event.signature.as_deref(),
            attest_level: &event.attest_level,
            timestamp: ts,
            cause_hash: None,
        };
        if let Err(e) = pg_append_signed_event_with_chain(&self.pool, insert_row).await {
            tracing::warn!(
                target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                argv0, caller,
                "failed to append process.spawn_audited audit row: {e}"
            );
        }
    }
}
