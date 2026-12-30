// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `SqliteStore` quarantine archive domain implementation.

use crate::db;
use crate::models::{Memory, MemoryLink, Tier};
use crate::store::{ArchiveImportOutcome, CallerContext, StoreError, StoreResult};

use super::errors::{archive_refusal, box_err, export_refusal, write_funnel_err};
use super::{SqliteStore, archive_migrate_9946};

impl SqliteStore {
    /// The one funnel of [`crate::store::MemoryStore::archive_purge`] and
    /// [`crate::store::MemoryStore::archive_purge_all`] (#9945).
    ///
    /// #936 (security-critical, 2026-05-20) — owner-vs-caller gate.
    /// Same posture as the postgres branch: non-admin callers are
    /// constrained to rows whose `metadata.agent_id` matches the
    /// caller (with the inbox-target carve-out); admin callers
    /// (`ctx.bypass_visibility == true`) bypass the filter. The shared
    /// admin-role allowlist at `handlers::admin_role::require_admin`
    /// exclusively controls who reaches the bypass branch.
    pub(super) async fn archive_purge_bounded(
        &self,
        ctx: &CallerContext,
        bound: crate::validate::ArchivePurgeBound,
    ) -> StoreResult<usize> {
        self.gate_record_stop()?;
        let bypass = ctx.bypass_visibility;
        let principal = ctx.effective_principal().to_string();
        self.with_write(move |conn| {
            if bypass {
                db::purge_archive(conn, bound).map_err(box_err)
            } else {
                db::purge_archive_for_caller(conn, &principal, bound).map_err(box_err)
            }
        })
        .await
    }

    /// v1.0.0 R19/A3 (#1948) — route-OUT dequarantine (delegates to the raw
    /// [`crate::storage::dequarantine`] primitive).
    pub(super) async fn dequarantine_impl(&self, id: &str) -> StoreResult<bool> {
        // Wave-2 B5 — route-OUT dequarantine is a record-plane mutation.
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            db::dequarantine(conn, id).map_err(box_err)
        })
        .await
    }

    /// #4208 — evidence-bound route-OUT (see the trait doc).
    pub(super) async fn dequarantine_verified_impl(
        &self,
        id: &str,
        verified_inbound: &crate::models::Memory,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        let verified_inbound = verified_inbound.clone();
        self.with_write(move |conn| {
            let id = id.as_str();
            let verified_inbound = &verified_inbound;
            db::dequarantine_if_verified_unit(conn, id, verified_inbound).map_err(box_err)
        })
        .await
    }

    /// v1.0.0 #2402 — the AUDITED operator release. Delegates to the sqlite
    /// reference free fn [`db::operator_dequarantine`], which carries the
    /// guarded `UPDATE` out of `quarantined` and the `memory.dequarantined`
    /// signed-chain row in ONE transaction so the audit can never lag the
    /// state change (the #1552 parity requirement).
    pub(super) async fn operator_dequarantine_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<bool> {
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            db::operator_dequarantine(conn, id, &ctx.agent_id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn operator_dequarantine_with_key_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
        operator_key: Option<&crate::storage::decontaminate::OperatorDecontaminateKey>,
    ) -> StoreResult<bool> {
        let id = id.to_string();
        let agent_id = ctx.agent_id.clone();
        let operator_key = operator_key
            .map(crate::storage::decontaminate::OperatorDecontaminateKey::clone_for_blocking);
        self.with_write(move |conn| {
            db::decontaminate::operator_dequarantine_with_key_sqlite(
                conn,
                &id,
                &agent_id,
                operator_key.as_ref(),
            )
            .map_err(box_err)
        })
        .await
    }

    pub(super) async fn decontaminate_subtree_impl(
        &self,
        ctx: &CallerContext,
        root_id: &str,
        max_depth: usize,
        dry_run: bool,
        operator_key: Option<&crate::storage::decontaminate::OperatorDecontaminateKey>,
    ) -> StoreResult<crate::storage::decontaminate::SubtreeDecontaminateReport> {
        if !dry_run {
            self.gate_record_stop()?;
        }
        let root_id = root_id.to_string();
        let agent_id = ctx.agent_id.clone();
        let operator_key = operator_key
            .map(crate::storage::decontaminate::OperatorDecontaminateKey::clone_for_blocking);
        self.with_write(move |conn| {
            db::decontaminate::decontaminate_subtree_sqlite(
                conn,
                &root_id,
                max_depth,
                &agent_id,
                dry_run,
                operator_key.as_ref(),
            )
            .map_err(box_err)
        })
        .await
    }

    /// v1.0.0 #2402 — operator quarantine listing (delegates to the raw
    /// [`crate::storage::list_quarantined`] primitive).
    pub(super) async fn list_quarantined_impl(
        &self,
        namespace: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            db::list_quarantined(conn, namespace, limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn list_quarantined_by_state_impl(
        &self,
        namespace: Option<&str>,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<crate::models::QuarantinedMemory>> {
        let namespace = namespace.map(str::to_string);
        let state = state.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            let state = state.as_deref();
            db::list_quarantined_by_state(conn, namespace, state, limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn get_content_for_quarantine_release_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<String>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            Ok(db::get_any(conn, id).map_err(box_err)?.map(|m| m.content))
        })
        .await
    }

    pub(super) async fn forget_impl(
        &self,
        _ctx: &CallerContext,
        namespace: Option<&str>,
        pattern: Option<&str>,
        tier: Option<&Tier>,
        archive: bool,
    ) -> StoreResult<usize> {
        if namespace.is_none() && pattern.is_none() && tier.is_none() {
            return Err(StoreError::InvalidInput {
                detail: crate::errors::msg::FORGET_FILTER_REQUIRED.to_string(),
            });
        }
        let namespace = namespace.map(str::to_string);
        let pattern = pattern.map(str::to_string);
        let tier = tier.cloned();
        self.with_write(move |conn| {
            let namespace = namespace.as_deref();
            let pattern = pattern.as_deref();
            let tier = tier.as_ref();
            db::forget(conn, namespace, pattern, tier, archive).map_err(box_err)
        })
        .await
    }

    pub(super) async fn forget_distinct_namespaces_impl(
        &self,
        pattern: Option<&str>,
        tier: Option<&Tier>,
    ) -> StoreResult<Vec<String>> {
        let pattern = pattern.map(str::to_string);
        let tier = tier.cloned();
        self.with_read(move |conn| {
            let pattern = pattern.as_deref();
            let tier = tier.as_ref();
            db::forget_distinct_namespaces(conn, pattern, tier).map_err(box_err)
        })
        .await
    }

    pub(super) async fn run_gc_impl(&self, archive: bool) -> StoreResult<usize> {
        self.with_write(move |conn| db::gc(conn, archive).map_err(box_err))
            .await
    }

    pub(super) async fn size_gc_impl(
        &self,
        namespace: &str,
        max_corpus_bytes: i64,
        archive: bool,
    ) -> StoreResult<usize> {
        let namespace = namespace.to_string();
        self.with_write(move |conn| {
            let namespace = namespace.as_str();
            db::size_gc(conn, namespace, max_corpus_bytes, archive).map_err(box_err)
        })
        .await
    }

    pub(super) async fn archive_restore_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<bool> {
        // v1.0.0 #3271 (in-class parity) — honour the trait's caller-owns
        // contract on this adapter too. Pre-fix this method discarded `_ctx`
        // and called the owner-BLIND `db::restore_archived`, exactly as the
        // postgres twin did. The HTTP restore handler's sqlite branch has
        // gated since #940 (it calls `db::restore_archived_for_caller`
        // directly), so this was a latent landmine rather than a live bypass —
        // but the trait method is a public SAL surface and the next caller to
        // reach for it must not silently inherit an owner-blind un-archive.
        // A non-owner gets `Ok(false)` (→ handler 404), the same disposition a
        // truly-absent id gives — no existence oracle. Operator lanes
        // (`ctx.bypass_visibility`) keep the owner-blind funnel, matching
        // `archive_purge` right above and the postgres twin.
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            if ctx.bypass_visibility {
                db::restore_archived(conn, id).map_err(box_err)
            } else {
                db::restore_archived_for_caller(conn, id, ctx.effective_principal())
                    .map_err(box_err)
            }
        })
        .await
    }

    pub(super) async fn archive_purge_impl(
        &self,
        ctx: &CallerContext,
        older_than: crate::validate::RetentionDays,
    ) -> StoreResult<usize> {
        self.archive_purge_bounded(
            ctx,
            crate::validate::ArchivePurgeBound::OlderThan(older_than),
        )
        .await
    }

    pub(super) async fn archive_purge_all_impl(&self, ctx: &CallerContext) -> StoreResult<usize> {
        self.archive_purge_bounded(ctx, crate::validate::ArchivePurgeBound::AllRows)
            .await
    }

    pub(super) async fn archive_by_ids_impl(
        &self,
        ctx: &CallerContext,
        ids: &[String],
        reason: Option<&str>,
    ) -> StoreResult<usize> {
        // #3193 (in-class parity, 2026-08-22) — honour the trait's
        // caller-owns contract on this adapter too. Pre-fix this method
        // discarded `_ctx` and called the owner-BLIND `db::archive_memory`,
        // exactly as the postgres twin did. It is unreachable from the
        // HTTP archive handler today (that branch calls
        // `db::archive_memory_for_caller` directly, per #940), so this is a
        // latent landmine rather than a live bypass — but the trait method
        // is a public SAL surface and the next caller to reach for it must
        // not silently inherit an owner-blind bulk soft-delete.
        //
        // `archive_memory_for_caller` is sqlite's own #940 gate: it permits
        // owner, inbox-target, and the legacy-unowned carve-out (#3124),
        // and reports a refusal as `Ok(false)`. This SAL batch turns a
        // refusal of a LIVE row into `PermissionDenied` for the whole batch
        // (#7097, postgres parity). Operator lanes
        // (`ctx.bypass_visibility`) keep the owner-blind funnel.
        let ctx = ctx.clone();
        let ids = ids.to_vec();
        let reason = reason.map(str::to_string);
        self.with_write(move |conn| {
            let ctx = &ctx;
            let ids = ids.as_slice();
            let reason = reason.as_deref();
            // Parity finding #2 (2026-08) — ALL-OR-NOTHING batch, matching the
            // postgres twin (`PostgresStore::archive_by_ids`, ONE `pool.begin()`
            // spanning every id). Pre-fix this looped `db::archive_memory`, which
            // opens its OWN `BEGIN IMMEDIATE` PER ID, so a failure part-way
            // through left a PARTIALLY archived batch committed: the prefix of
            // ids had their live rows DELETED and moved to `archived_memories`
            // while the remainder stayed live, and the caller saw only an `Err`
            // with no way to learn how far the batch got. Replay / DR tooling
            // could not assume the same post-failure state machine on the two
            // backends. Wrapping the whole loop in ONE transaction (and calling
            // the tx-free `archive_memory_no_tx` core inside it) makes a
            // mid-batch failure roll the ENTIRE batch back, so the batch is
            // atomic on both backends.
            //
            // Transaction-aware for the same reason `update_with_expected_version`
            // is (a nested `BEGIN` fails with "cannot start a transaction within
            // a transaction"): open our own tx ONLY when the caller does not
            // already hold one.
            //
            // #3193 — owner gate INSIDE the same tx, before the owner-blind
            // `archive_memory_no_tx` core. A foreign-owned / unstamped-refused
            // LIVE id refuses the whole batch with `PermissionDenied` (#7097,
            // the postgres contract); an id with no live row is `continue` (not
            // counted), so absent ids are not an existence oracle. Operator lanes
            // (`ctx.bypass_visibility`) skip the gate. The predicate is the
            // ONE #3124 owner predicate shared with `db::archive_memory_for_caller`
            // (`db::caller_may_mutate_live_row`, a plain read) so a nested
            // `BEGIN` is never opened inside this outer tx.
            let owns_tx = conn.is_autocommit();
            let write_txn = if owns_tx {
                Some(crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?)
            } else {
                None
            };
            let caller = ctx.effective_principal().to_string();
            let bypass = ctx.bypass_visibility;
            let batch = (|| -> StoreResult<usize> {
                let mut moved = 0usize;
                for id in ids {
                    if !bypass {
                        // v1.0.0 #3296 A5 (ERRORS-19) — PROPAGATE the probe's
                        // Result. Pre-fix this `.unwrap_or(false)` masked a DB
                        // error as a non-ownership SKIP, silently leaving a row
                        // live (the caller saw a smaller `moved` count with no
                        // error), while the postgres twin was hardened the
                        // opposite way in the same commit — the two adapters
                        // disagreed on probe-error disposition. The probe maps a
                        // missing row to `Ok(false)`, so the only `Err` here is a
                        // genuine backend fault, which must roll the whole batch
                        // back (the closure returns `StoreResult`).
                        let owned = db::caller_may_mutate_live_row(
                            conn,
                            id,
                            &caller,
                            crate::identity::owner_stamp::funnel::ARCHIVE,
                        )
                        .map_err(box_err)?;
                        if !owned {
                            // #7097 - postgres parity: a LIVE row the caller may
                            // not archive refuses the whole batch with
                            // `PermissionDenied` (the tx rolls back, nothing is
                            // archived); an id with no live row stays a silent
                            // skip (the count-delta contract, not an existence
                            // oracle for absent ids).
                            if let Some(refusal) =
                                archive_refusal(conn, id, &caller).map_err(box_err)?
                            {
                                return Err(refusal);
                            }
                            continue;
                        }
                    }
                    if db::archive_memory_no_tx(conn, id, reason).map_err(box_err)? {
                        moved += 1;
                    }
                }
                Ok(moved)
            })();
            match batch {
                Ok(moved) => {
                    if let Some(txn) = write_txn {
                        txn.commit().map_err(box_err)?;
                    }
                    Ok(moved)
                }
                Err(e) => {
                    if let Some(txn) = write_txn {
                        txn.rollback();
                    }
                    Err(e)
                }
            }
        })
        .await
    }

    pub(super) async fn export_memories_impl(&self) -> StoreResult<Vec<Memory>> {
        // NOTE: operator/admin export surface — not tenant-facing.
        // Backs the `/api/v1/admin/export` endpoint (api-key gated).
        // Intentionally does NOT apply the scope=private filter so a
        // full-fidelity backup round-trips every row regardless of
        // metadata.scope. Admin-only by contract; documented at the
        // trait level.
        self.with_read(move |conn| db::export_all(conn).map_err(export_refusal))
            .await
    }

    pub(super) async fn export_links_impl(&self) -> StoreResult<Vec<MemoryLink>> {
        self.with_read(move |conn| {
            // #10409 — match `PostgresStore::export_links` (L-1): omit `"unsigned"`
            // while preserving non-unsigned levels so both backends emit identical
            // link shapes (`db::export_links` keeps `attest_level: None` for L-8).
            crate::storage::portability_sqlite::export_links_with_attestation(conn).map_err(box_err)
        })
        .await
    }

    pub(super) async fn read_atom_columns_impl(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<Vec<crate::store::AtomColumnsDto>> {
        crate::store::require_atom_columns_admin(ctx, crate::store::OP_READ_ATOM_COLUMNS)?;
        let ids = ids.to_vec();
        self.with_read(move |conn| {
            let ids = ids.as_slice();
            crate::storage::portability_sqlite::atom_columns_read(conn, ids).map_err(box_err)
        })
        .await
    }

    pub(super) async fn apply_atom_columns_impl(
        &self,
        ctx: &CallerContext,
        entries: &[crate::store::AtomColumnsDto],
    ) -> StoreResult<crate::store::AtomColumnsApplied> {
        crate::store::require_atom_columns_admin(ctx, "apply_atom_columns")?;
        let entries = entries.to_vec();
        self.with_write(move |conn| {
            let entries = entries.as_slice();
            // ONE BEGIN IMMEDIATE transaction for the whole sidecar: a refusal
            // drops the guard (ROLLBACK) and leaves every column as it was.
            let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let applied =
                crate::storage::portability_sqlite::atom_columns_apply(conn, entries, &|_| true)
                    .map_err(|e| crate::store::atom_columns_store_err(&e))?;
            txn.commit().map_err(box_err)?;
            Ok(applied)
        })
        .await
    }

    #[allow(clippy::too_many_lines)]
    pub(super) async fn import_rows_impl(
        &self,
        ctx: &CallerContext,
        req: crate::store::AdminImportRequest,
    ) -> StoreResult<crate::store::AdminImportOutcome> {
        use std::collections::{HashMap, HashSet};

        use crate::models::{GovernanceDecision, field_names};
        use crate::store::sal_portability::atom_columns_pure as atom_columns;

        let crate::store::AdminImportRequest {
            caller,
            memories,
            links,
            atom_entries,
            agent_lineage,
            signed_events,
            quarantine_unverified,
        } = req;
        let atom_bundle_ids: HashSet<String> = if atom_entries.is_empty() {
            HashSet::new()
        } else {
            memories.iter().map(|m| m.id.clone()).collect()
        };
        if !atom_entries.is_empty() {
            let view: HashSet<&str> = atom_bundle_ids.iter().map(String::as_str).collect();
            if let Err(refused) = atom_columns::check_bundle(&atom_entries, &view) {
                return Err(StoreError::InvalidInput {
                    detail: refused.reason,
                });
            }
        }

        let ctx = ctx.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let import_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let prior_lineage = if agent_lineage.is_empty() {
                Vec::new()
            } else {
                crate::storage::portability_sqlite::sqlite_prior_lineage_state(conn, &agent_lineage)
                    .map_err(|e| StoreError::IntegrityFailed {
                        detail: e.to_string(),
                    })?
            };
            let claimed_agent_memories: Vec<Memory> = if agent_lineage.is_empty() {
                Vec::new()
            } else {
                memories
                    .iter()
                    .filter(|m| m.namespace == crate::models::AGENTS_NAMESPACE)
                    .cloned()
                    .collect()
            };
            let mut imported = 0usize;
            let mut stored_ids: Vec<String> = Vec::new();
            let mut atom_written: HashSet<String> = HashSet::new();
            let mut atom_merged: HashMap<String, String> = HashMap::new();
            let mut pubkey_bindings_stripped = 0usize;
            let mut quarantined_unverified = 0usize;
            let mut errors = Vec::new();
            let mut pending: Vec<serde_json::Value> = Vec::new();

            for mut mem in memories {
                let original_claim = crate::store::restamp_imported_agent_id(&mut mem, &caller);
                if crate::storage::strip_unproven_agent_pubkey_binding(&mut mem) {
                    pubkey_bindings_stripped += 1;
                    errors.push(
                        crate::errors::import_messages::import_pubkey_stripped_warning(&mem.id),
                    );
                }
                let resolved_pubkeys = if let Some(author) =
                    crate::identity::attest::presented_attestation_author_needing_bound_key(
                        &mem,
                        original_claim.as_deref(),
                    ) {
                    match db::agent_pubkey_for_attestation_at(conn, author, &mem.created_at) {
                        Ok(bound) => Some(bound),
                        Err(_) => {
                            errors.push(
                                crate::errors::import_messages::import_key_history_unavailable_msg(
                                ),
                            );
                            continue;
                        }
                    }
                } else {
                    None
                };
                let attest = crate::identity::attest::reconcile_imported_attestation(
                    &mut mem,
                    original_claim.as_deref(),
                    true,
                    resolved_pubkeys.as_ref(),
                );
                if let Some(cause) = attest.skipped() {
                    errors.push(crate::errors::import_messages::import_attest_refused_msg(
                        &cause,
                    ));
                    continue;
                }
                crate::store::sal_portability::dto_pure::normalise_import_overlay(&mut mem, false);
                if let Err(e) = crate::validate::RequestValidator::validate_memory(&mem) {
                    errors.push(
                        crate::store::sal_bulk_row_error::sanitize_bulk_row_error(&e.to_string())
                            .to_string(),
                    );
                    continue;
                }
                if crate::store::sal_portability::dto_pure::quarantine_if_unverified_import(
                    &mut mem,
                    quarantine_unverified,
                ) {
                    quarantined_unverified += 1;
                }
                let agent_id = mem
                    .metadata
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(caller.as_str());
                let payload_for_pending =
                    serde_json::to_value(&mem).unwrap_or_else(|_| serde_json::json!({}));
                if let Err(reason) = crate::store::sal_hooks::consult_pre_governance_decision_gate(
                    &mem.namespace,
                    "store",
                    agent_id,
                    None,
                ) {
                    errors.push(
                        crate::errors::import_messages::import_pre_governance_refusal_msg(
                            &mem.id, &reason,
                        ),
                    );
                    continue;
                }
                match db::enforce_governance(
                    conn,
                    crate::models::GovernedAction::Store,
                    &mem.namespace,
                    agent_id,
                    None,
                    None,
                    &payload_for_pending,
                    ctx.capability.as_ref(),
                ) {
                    Ok(GovernanceDecision::Allow) => {}
                    Ok(GovernanceDecision::Deny(refusal)) => {
                        let mut msg =
                            String::with_capacity(mem.id.len() + 2 + 50 + refusal.reason.len());
                        msg.push_str(&mem.id);
                        msg.push_str(": ");
                        msg.push_str(&crate::governance::deny_message(
                            "import",
                            crate::governance::DenyGate::Governance,
                            &refusal.reason,
                        ));
                        errors.push(msg);
                        continue;
                    }
                    Ok(GovernanceDecision::Pending(pending_id)) => {
                        pending.push(serde_json::json!({
                            "id": mem.id,
                            "namespace": mem.namespace,
                            (field_names::PENDING_ID): pending_id,
                        }));
                        continue;
                    }
                    Err(e) => {
                        errors.push(crate::errors::import_messages::import_governance_error_msg(
                            &mem.id, &e,
                        ));
                        continue;
                    }
                }
                match crate::storage::portability_sqlite::in_row_savepoint(conn, || {
                    let before = match db::get(conn, &mem.id)? {
                        None => None,
                        Some(existing) => Some((
                            !db::imported_row_diverges(&existing, &mem),
                            crate::storage::portability_sqlite::columns_all_null(conn, &mem.id)?,
                        )),
                    };
                    let stored = if signed_events.is_empty() {
                        db::insert_with_source_clock(conn, &mem)?
                    } else {
                        db::insert_with_source_clock_without_audit(conn, &mem)?
                    };
                    let takes = match before {
                        None => true,
                        Some((before_same, before_all_null)) => {
                            let after_same = db::get(conn, &mem.id)?
                                .is_some_and(|after| !db::imported_row_diverges(&after, &mem));
                            atom_columns::written_row_takes_entry(
                                before_same,
                                before_all_null,
                                after_same,
                            )
                        }
                    };
                    Ok((takes, stored))
                }) {
                    Ok((takes, stored_id)) => {
                        imported += 1;
                        if stored_id != mem.id {
                            atom_merged.insert(mem.id.clone(), stored_id.clone());
                        } else if takes {
                            atom_written.insert(stored_id.clone());
                        }
                        stored_ids.push(stored_id);
                    }
                    Err(e) => {
                        errors.push(
                            crate::store::sal_bulk_row_error::sanitize_bulk_row_error(
                                &e.to_string(),
                            )
                            .to_string(),
                        );
                    }
                }
            }

            let (link_receipt, landed_links) =
                crate::storage::portability_link_restore_sqlite::restore_links_on_conn(
                    conn,
                    links,
                    &caller,
                    crate::store::sal_bulk_row_error::sanitize_bulk_row_error,
                );

            let mut atoms_absent = None;
            if !atom_entries.is_empty() {
                if let Err(refused) = atom_columns::check_merged(&atom_entries, &atom_merged) {
                    drop(import_txn);
                    return Err(StoreError::InvalidInput {
                        detail: refused.reason,
                    });
                }
                let applied = crate::storage::portability_sqlite::atom_columns_apply(
                    conn,
                    &atom_entries,
                    &|id| atom_written.contains(id),
                )
                .map_err(|e| crate::store::atom_columns_store_err(&e))?;
                atoms_absent = Some(applied.parents_absent);
            }

            let (agent_lineage_staged, lineage_rebound, lineage_warnings) =
                if agent_lineage.is_empty() {
                    (0, 0, Vec::new())
                } else {
                    let (staged, _, rebound, _, warnings) =
                        crate::storage::portability_sqlite::sqlite_stage_and_rebind_lineage(
                            conn,
                            &prior_lineage,
                            &claimed_agent_memories,
                            &agent_lineage,
                            &signed_events,
                        )
                        .map_err(|e| StoreError::IntegrityFailed {
                            detail: e.to_string(),
                        })?;
                    (staged, rebound, warnings)
                };
            import_txn.commit().map_err(box_err)?;
            Ok(crate::store::AdminImportOutcome {
                imported,
                stored_ids,
                landed_links,
                link_receipt,
                errors,
                pending,
                pubkey_bindings_stripped,
                atoms_absent,
                agent_lineage_staged,
                lineage_rebound,
                lineage_warnings,
                quarantined_unverified,
            })
        })
        .await
    }

    pub(super) async fn import_lineage_impl(
        &self,
        _ctx: &CallerContext,
        req: crate::store::LineageImportRequest,
    ) -> StoreResult<crate::store::LineageImportOutcome> {
        self.with_write(move |conn| {
            let import_txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let prior = crate::storage::portability_sqlite::sqlite_prior_lineage_state(
                conn,
                &req.agent_lineage,
            )
            .map_err(|e| StoreError::IntegrityFailed {
                detail: e.to_string(),
            })?;
            let claimed_memories = req.memories.clone();
            for mut mem in req.memories {
                let _ = crate::store::restamp_imported_agent_id(&mut mem, &req.caller);
                let _ = crate::storage::strip_unproven_agent_pubkey_binding(&mut mem);
                let exists: i64 = conn
                    .query_row(
                        crate::storage::SQL_COUNT_MEMORY_BY_NS_TITLE,
                        rusqlite::params![&mem.namespace, &mem.title],
                        |r| r.get(0),
                    )
                    .map_err(box_err)?;
                if exists == 0 {
                    if req.signed_events.is_empty() {
                        db::insert_with_source_clock(conn, &mem).map_err(write_funnel_err)?;
                    } else {
                        db::insert_with_source_clock_without_audit(conn, &mem)
                            .map_err(write_funnel_err)?;
                    }
                }
            }
            let (agent_lineage_staged, signed_events_staged, rebound, lineage_verdict, warnings) =
                crate::storage::portability_sqlite::sqlite_stage_and_rebind_lineage(
                    conn,
                    &prior,
                    &claimed_memories,
                    &req.agent_lineage,
                    &req.signed_events,
                )
                .map_err(|e| StoreError::IntegrityFailed {
                    detail: e.to_string(),
                })?;
            import_txn.commit().map_err(box_err)?;
            Ok(crate::store::LineageImportOutcome {
                agent_lineage_staged,
                signed_events_staged,
                rebound,
                lineage_verdict,
                warnings,
            })
        })
        .await
    }

    pub(super) async fn export_memories_page_impl(
        &self,
        cursor: Option<&crate::export_paging::ExportCursor>,
        limit: usize,
        as_of: chrono::DateTime<chrono::Utc>,
        namespace: Option<&str>,
    ) -> StoreResult<crate::export_paging::ExportMemoriesPage> {
        let cursor = cursor.cloned();
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let cursor = cursor.as_ref();
            let namespace = namespace.as_deref();
            db::export_page::memories_page(conn, cursor, limit, as_of, namespace)
                .map_err(export_refusal)
        })
        .await
    }

    pub(super) async fn export_links_page_impl(
        &self,
        scope: &crate::export_paging::ExportPageScope,
        survivors: &std::collections::HashSet<String>,
    ) -> StoreResult<crate::export_paging::ExportLinksPage> {
        let scope = scope.clone();
        let survivors = survivors.clone();
        self.with_read(move |conn| {
            let scope = &scope;
            let survivors = &survivors;
            db::export_page::links_page(conn, scope, survivors).map_err(box_err)
        })
        .await
    }

    /// FX-C2-batch5 — list archived memories. Thin delegate to
    /// `db::list_archived`; returns the same JSON row shape across
    /// backends.
    pub(super) async fn list_archived_impl(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            db::list_archived(conn, namespace, limit, offset).map_err(box_err)
        })
        .await
    }

    pub(super) async fn export_archived_page_impl(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<crate::store::ArchivedMemoryRow>> {
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            archive_migrate_9946::export_archived_page_sqlite(conn, namespace, limit, offset)
        })
        .await
    }

    pub(super) async fn import_archived_impl(
        &self,
        rows: &[crate::store::ArchivedMemoryRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        let rows = rows.to_vec();
        self.with_write(move |conn| {
            let rows = rows.as_slice();
            archive_migrate_9946::import_archived_sqlite(conn, rows)
        })
        .await
    }

    pub(super) async fn export_archived_links_page_impl(
        &self,
        namespace: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> StoreResult<Vec<crate::store::ArchivedMemoryLinkRow>> {
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let namespace = namespace.as_deref();
            archive_migrate_9946::export_archived_links_page_sqlite(conn, namespace, limit, offset)
        })
        .await
    }

    pub(super) async fn import_archived_links_impl(
        &self,
        rows: &[crate::store::ArchivedMemoryLinkRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        let rows = rows.to_vec();
        self.with_write(move |conn| {
            let rows = rows.as_slice();
            archive_migrate_9946::import_archived_links_sqlite(conn, rows)
        })
        .await
    }

    pub(super) async fn archive_stats_impl(&self) -> StoreResult<serde_json::Value> {
        self.with_read(move |conn| db::archive_stats(conn).map_err(box_err))
            .await
    }
}
