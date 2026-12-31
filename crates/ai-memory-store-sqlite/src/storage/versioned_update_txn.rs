// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9405 / #9273 - the gated update funnel behind [`update_with_expected_version`]:
//! the #1955 record-stop gate, then ONE write transaction (opened or joined)
//! holding the stored-row read, the `_agents` ledger projection, the sealed-row
//! probe and the UPDATE. The gate and the write SQL share this one fn span so
//! the B7 structural scanner credits the gate to the fn that writes. Own child
//! module so `src/storage/mod.rs` stays under its qual_10 module-size ceiling
//! (submodule over a ceiling bump, the `title_slot_archive` precedent).

use super::*;

const SEAL_PERSIST_FAILED_DETAIL: &str = "failed to persist session seal";
const AGENT_PROJECTION_GUARD_PREFIX: &str = "agent_projection_guard:";

fn is_funnel_refusal_sqlite(e: &rusqlite::Error) -> bool {
    match e {
        rusqlite::Error::SqliteFailure(_, Some(text)) => {
            crate::errors::session_signer_funnel::funnel_refusal(text).is_some()
        }
        rusqlite::Error::UserFunctionError(inner) => {
            crate::errors::session_signer_funnel::funnel_refusal(&inner.to_string()).is_some()
        }
        _ => false,
    }
}

/// #9405 / #9273 - the gated body of [`update_with_expected_version`]. It
/// does not need the caller to hold a transaction: the record-stop gate
/// runs first (before any transaction is opened, so a stopped store refuses
/// without taking the write lock), then the fn itself opens a write
/// transaction (or joins the caller's) and runs the reads and the UPDATE in
/// it, so they see one snapshot under the write lock. A refusal leaves a
/// caller's transaction open for the caller to roll back.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn update_with_expected_version_gated(
    conn: &Connection,
    id: &str,
    title: Option<&str>,
    content: Option<&str>,
    tier: Option<&Tier>,
    namespace: Option<&str>,
    tags: Option<&Vec<String>>,
    priority: Option<i32>,
    confidence: Option<f64>,
    expires_at: Option<&str>,
    metadata: Option<&serde_json::Value>,
    source_uri: Option<&str>,
    expected_version: Option<i64>,
    // v1.0.0 #1834 — opt-in claim-bitemporal `valid_until` patch. `None` leaves
    // the stored value alone (COALESCE at the SQL layer); `Some(v)` closes/moves
    // the claim's valid interval. `valid_from` is IMMUTABLE — it is never in the
    // UPDATE SET list, so it is always preserved (the genesis assertion instant).
    valid_until: Option<&str>,
    authority_origin: Option<crate::models::AuthorityOrigin>,
    falsifiers: Option<&[crate::models::Falsifier]>,
    is_operator: bool,
) -> Result<(bool, bool)> {
    // #1955 R45 — record-stop fence for the update funnel. It runs before the
    // transaction opens: a stopped store refuses without taking the write lock.
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // #9405 - every read the write depends on (the stored row, the `_agents`
    // ledger projection, the sealed-row probe) and the UPDATE run in ONE
    // write transaction (BEGIN IMMEDIATE, or the caller's): a bind / rebind /
    // revoke cannot commit between the projection read and the row write.
    // decision: project inside the transaction over retrying on guard abort,
    // because the retry hides the race and the invariant is one transaction.
    connection::in_write_txn(conn, || {
        let mut stmt = conn.prepare_cached(SQL_SELECT_MEMORY_ROW_BY_ID)?;
        let mut rows = stmt.query_map(params![id], super::embed_cas::row_with_envelope)?;
        let Some(Ok((existing, pre_envelope))) = rows.next() else {
            return Ok((false, false));
        };
        drop(rows);
        drop(stmt);
        super::embed_cas::after_update_preread(conn, id);

        // v1.0.0 #1834 (pre-ship 3x7) — canonicalize the opt-in `valid_until`
        // patch at this funnel so the close instant persists in the fixed UTC
        // rendering the TEXT predicates compare correctly (a `Z`/offset-rendered
        // close would otherwise mis-order against a canonical `valid_at`).
        let valid_until_canon = crate::validate::canonical_valid_time_opt(valid_until);
        let valid_until = valid_until_canon.as_deref();

        // v0.7.0 Provenance Gap 1 (#884) — pre-check optimistic gate.
        // The same predicate is also asserted atomically inside the
        // UPDATE statement below so a racing writer that slipped in
        // between the SELECT and the UPDATE still fails CONFLICT.
        if let Some(expected) = expected_version
            && existing.version != expected
        {
            return Err(VersionConflict {
                id: existing.id.clone(),
                expected,
                current: existing.version,
            }
            .into());
        }

        let new_title = title.unwrap_or(&existing.title);
        let new_content = content.unwrap_or(&existing.content);

        // Tier downgrade protection: never downgrade, consistent with insert path.
        let effective_tier = match (tier, &existing.tier) {
            (Some(requested), existing_tier) => match (existing_tier, requested) {
                (Tier::Long, _) => &Tier::Long,         // long never downgrades
                (Tier::Mid, Tier::Short) => &Tier::Mid, // mid never downgrades to short
                (_, requested) => requested,            // upgrades and same-tier are fine
            },
            (None, existing_tier) => existing_tier,
        };

        let namespace = namespace.unwrap_or(&existing.namespace);
        let tags = tags.unwrap_or(&existing.tags);
        let priority = priority.unwrap_or(existing.priority);
        let confidence = confidence.unwrap_or(existing.confidence);
        // S3-P0-3 (#10830): capture explicit clear BEFORE shadowing `expires_at`
        // so `expires_at = Some("" | "null")` is never silently masked by
        // `existing.effective_expires_at()` during attestation reconciliation.
        let explicitly_cleared_expires_at = matches!(expires_at, Some("" | "null"));
        // Treat empty string as None (clear expiry) — don't store "" in the DB
        let expires_at = match expires_at {
            Some("" | "null") => None,
            // #10403 — a caller expiry that does not parse is refused with
            // the exact write-clock reason (the postgres funnel gives the
            // same), never stored verbatim. The stored value carried forward
            // below is not re-checked: a legacy row keeps its bytes.
            Some(v) => {
                crate::models::write_clock::WriteClock::from_caller(
                    crate::models::field_names::EXPIRES_AT,
                    v,
                )?;
                Some(v)
            }
            None => existing.expires_at.as_deref(),
        };
        // v1.0.0 #2331 (FBL-01) — the #1626 tier→long ⇒ expires_at = NULL
        // coupling, sqlite parity with BOTH postgres update funnels
        // (`update_with_expected_version_once` + the trait `update`) and with
        // this file's own insert ON CONFLICT arm / fold auto-promote / both
        // promote surfaces. When the EFFECTIVE tier is Long the merged expiry
        // is forced NULL — overriding a caller-supplied patch value AND the
        // existing row's stale short/mid TTL — because the GC reap predicate
        // is tier-blind (`expires_at IS NOT NULL AND expires_at < now`), so a
        // leftover TTL on a promoted "permanent" row would archive it (or
        // hard-delete + crypto-erase it under archive_on_gc=false) at the
        // stale deadline. Silent destruction of a documented-permanent row is
        // a direct North-Star data-integrity violation.
        let expires_at = if matches!(*effective_tier, Tier::Long) {
            None
        } else {
            expires_at
        };
        // v1.0.0 #2332 (FBL-02) — canonicalize the merged expiry (caller patch
        // OR carried-forward stored value) to the fixed-UTC v86 rendering so
        // the lexicographic expiry predicates (GC / recall / touch-fold MAX
        // floors) compare chronologically. Unparseable values pass through
        // byte-for-byte (fail-safe). Also heals a legacy offset rendering on
        // the existing row the first time the row is patched.
        let expires_canon = crate::validate::canonical_valid_time_opt(expires_at);
        let expires_at = expires_canon.as_deref();
        // #2060 — TRACT covenant clause 2: authorship-immutability gate.
        // Consult BEFORE the shadow below so we see the caller's RAW patch
        // metadata (not whatever an upstream `preserve_provenance_keys` call
        // may have already restored to `existing`'s value).
        consult_authorship_immutable_gate(
            existing.metadata.get("agent_id").and_then(|v| v.as_str()),
            metadata,
        )?;
        let metadata = metadata.unwrap_or(&existing.metadata);
        // STD2-P1-6 (#10830) — run origin-blind storage redaction on the
        // post-merge candidate BEFORE computing `content_changed`,
        // `STD2-NHI-P0-1` corroboration hashes, or `#3420` signed-attestation
        // reconciliation so redacted writes never preserve a stale
        // `write_signature` or hash unredacted bytes into `corroboration`.
        let effective_authority_origin = if let Some(req_origin) = authority_origin {
            crate::models::validate_authority_origin_update(
                existing.authority_origin,
                req_origin,
                is_operator,
            )
            .map_err(anyhow::Error::msg)?
        } else {
            existing.authority_origin
        };
        let effective_falsifiers = falsifiers
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| existing.falsifiers.clone());
        let pre_screen_candidate = Memory {
            tier: effective_tier.clone(),
            namespace: namespace.to_string(),
            title: new_title.to_string(),
            content: new_content.to_string(),
            tags: tags.clone(),
            priority,
            confidence,
            expires_at: expires_at.map(str::to_string),
            metadata: metadata.clone(),
            source_uri: source_uri
                .map(str::to_string)
                .or_else(|| existing.source_uri.clone()),
            // v1.0.0 #1834 — reflect the post-merge valid_until for governance
            // (valid_from is carried immutably by the `..existing` spread).
            valid_until: valid_until
                .map(str::to_string)
                .or_else(|| existing.valid_until.clone()),
            authority_origin: effective_authority_origin,
            falsifiers: effective_falsifiers,
            ..existing.clone()
        };
        let screened =
            crate::secret_screen::redact_memory_for_storage_checked(&pre_screen_candidate)?
                .unwrap_or(pre_screen_candidate);
        let new_title = screened.title.as_str();
        let new_content = screened.content.as_str();
        let tags = &screened.tags;
        let metadata = &screened.metadata;
        let after_source_uri = screened.source_uri.as_deref();
        let after_falsifiers_json = serde_json::to_string(&screened.falsifiers)?;
        let content_changed = new_title != existing.title || new_content != existing.content;

        // #8443 — drop a caller `content_principal` the row never had (the SQL
        // overlay re-applies only an existing one).
        let scrubbed =
            crate::role_grounding::scrub_uninherited_principal(&existing.metadata, metadata);
        // #10830 (`STD2-NHI-P0-1`) — bait-and-switch & metadata-TOCTOU
        // defense-in-depth inside the write transaction:
        // * Any mutation to `title`, `content`, or canonicalized `valid_until`
        //   resets `metadata.corroboration` to `Asserted` bound to the new
        //   post-redaction content SHA-256 and version.
        // * On a non-substantive metadata update, unconditionally preserve
        //   `existing.metadata.corroboration` while holding the write lock so
        //   concurrent corroborations cannot be clobbered by a stale pre-read.
        // * Unconditionally downgrade caller-supplied `model_family_attest`.
        let existing_valid_until_canon =
            crate::validate::canonical_valid_time_opt(existing.valid_until.as_deref());
        let effective_valid_until = valid_until.or(existing_valid_until_canon.as_deref());
        let valid_until_changed =
            valid_until.is_some() && valid_until != existing_valid_until_canon.as_deref();
        let mut corrob_adjusted_meta: Option<serde_json::Value> = None;
        if (content_changed || valid_until_changed)
            && (existing
                .metadata
                .get(crate::corroboration::CORROBORATION_METADATA_KEY)
                .is_some()
                || scrubbed
                    .get(crate::corroboration::CORROBORATION_METADATA_KEY)
                    .is_some())
        {
            let mut m = (*scrubbed).clone();
            let new_sha = crate::corroboration::corroboration_content_sha256(
                new_title,
                new_content,
                existing.valid_from.as_deref(),
                effective_valid_until,
            );
            crate::corroboration::reset_corroboration_metadata_for_mutation(
                &existing.metadata,
                &mut m,
                crate::corroboration::active_corroboration_config(),
                new_sha,
                Some(existing.version.saturating_add(1)),
            );
            corrob_adjusted_meta = Some(m);
        } else if !content_changed
            && !valid_until_changed
            && scrubbed.get(crate::corroboration::CORROBORATION_METADATA_KEY)
                != existing
                    .metadata
                    .get(crate::corroboration::CORROBORATION_METADATA_KEY)
        {
            let mut m = (*scrubbed).clone();
            crate::corroboration::preserve_corroboration_metadata(&existing.metadata, &mut m);
            corrob_adjusted_meta = Some(m);
        }
        // Unconditionally downgrade caller-supplied `model_family_attest = "loader_observed"`
        // even on content-changing updates of uncorroborated rows.
        let has_loader_attest = corrob_adjusted_meta
            .as_ref()
            .unwrap_or(&scrubbed)
            .get(crate::identity::META_KEY_MODEL_FAMILY_ATTEST)
            .and_then(|v| v.as_str())
            == Some("loader_observed");
        if has_loader_attest {
            let target = corrob_adjusted_meta.get_or_insert_with(|| (*scrubbed).clone());
            crate::identity::downgrade_loader_attest_on_caller_mutation(target);
        }
        // #10830 (`DIST-P1-3`) — callers can neither forge nor advance
        // `_local_restored_at` on local updates.
        if corrob_adjusted_meta
            .as_ref()
            .unwrap_or(&scrubbed)
            .get(field_names::LOCAL_RESTORED_AT)
            != existing.metadata.get(field_names::LOCAL_RESTORED_AT)
        {
            let target = corrob_adjusted_meta.get_or_insert_with(|| (*scrubbed).clone());
            crate::models::crdt_merge::preserve_or_strip_local_restored_at(
                &existing.metadata,
                target,
            );
        }
        let metadata = corrob_adjusted_meta.as_ref().unwrap_or(&scrubbed);

        // #3420 (security-high) — reconcile the row's ATTESTATION with the signed
        // envelope this update is about to write (post-redaction and
        // post-corroboration). `PUT /memories/{id}` (and the MCP / CLI twins,
        // which all funnel here) can rewrite `title`, `content` and `namespace`
        // — all INSIDE the signed `SignableWrite` envelope — while #3015
        // preserves `metadata.attest_level` / `metadata.write_signature` across
        // the patch. The shared entitlement funnel keeps the stored attestation
        // while the envelope is intact, drops it to `claimed` (signature
        // removed) when the envelope is rewritten (including by storage
        // redaction), and never lets an update MINT one from caller-supplied
        // metadata.
        let existing_agent_id = metadata_agent_id_slot(&existing.metadata).unwrap_or("");
        let after_valid_until = valid_until.or(existing.valid_until.as_deref());
        let after_lifecycle = existing.lifecycle_state.as_str();
        let attest_entitled = crate::identity::attest::entitled_update_attestation(
            &existing.metadata,
            crate::identity::attest::SignedEnvelopeFields::from_memory(
                &existing,
                existing_agent_id,
            ),
            crate::identity::attest::SignedEnvelopeFields {
                agent_id: existing_agent_id,
                namespace,
                title: new_title,
                kind: existing.memory_kind.as_str(),
                created_at: &existing.created_at,
                content: new_content,
                scope: metadata.get("scope").and_then(serde_json::Value::as_str),
                tier: effective_tier.as_str(),
                priority,
                confidence_bits: crate::identity::sign::canonical_confidence_bits(confidence),
                tags,
                user_metadata_sha256: crate::identity::sign::canonical_user_metadata_sha256(
                    metadata,
                ),
                expires_at: if matches!(*effective_tier, Tier::Long)
                    || explicitly_cleared_expires_at
                {
                    None
                } else {
                    expires_at
                        .map(std::borrow::Cow::Borrowed)
                        .or_else(|| existing.effective_expires_at().map(std::borrow::Cow::Owned))
                },
                source_uri: after_source_uri,
                valid_from: existing
                    .valid_from
                    .as_deref()
                    .map(std::borrow::Cow::Borrowed),
                valid_until: after_valid_until.map(std::borrow::Cow::Borrowed),
                lifecycle_state: after_lifecycle,
                authority_origin: screened.authority_origin.as_str(),
                falsifiers_sha256:
                    crate::identity::attest::SignedEnvelopeFields::falsifiers_sha256_for(
                        &screened.falsifiers,
                    ),
            },
        );
        let attest_reconciled =
            crate::identity::attest::apply_entitled_attestation(metadata, &attest_entitled);
        if attest_reconciled.is_some() {
            tracing::warn!(
                target: "ai_memory::storage::update",
                memory_id = %existing.id,
                downgrade = attest_entitled.is_downgrade_from(&existing.metadata),
                "update reconciled the row's attestation: the persisted \
                 attest_level/write_signature are the substrate-entitled pair for the \
                 post-update signed envelope, not the caller-supplied or stale ones (#3420)"
            );
        }
        let metadata = attest_reconciled.as_ref().unwrap_or(metadata);

        // #1451 (SEC, HIGH) — substrate governance pre-write gate on the
        // optimistic-update path. Consult on the final reconciled row BEFORE
        // any SQL touches the DB; a refusal returns the typed GovernanceRefusal
        // with no row mutated.
        let governed = Memory {
            metadata: metadata.clone(),
            ..screened
        };
        consult_governance_pre_write(&governed)?;
        let new_title = governed.title.as_str();
        let new_content = governed.content.as_str();
        let tags = &governed.tags;
        let metadata = &governed.metadata;
        let source_uri = governed.source_uri.as_deref();
        // #8341 - the ledger projection, read under the write lock (#9405).
        let projected = agent_projection::projected(conn, &governed)?;
        let (new_content, metadata) = projected.as_ref().map_or((new_content, metadata), |p| {
            (p.content.as_str(), &p.metadata)
        });

        // v1.0.0 #2383 (N1) — resolve the retained agent id up front so both
        // the atomic v2 pre-seal below and at-rest content encryption target
        // the same owner the SQL `json_patch` overlay preserves.
        let update_agent_id = metadata_agent_id_slot(&existing.metadata)
            .or_else(|| metadata_agent_id_slot(metadata))
            .unwrap_or("");

        // S3-P0-3 (#10830) — atomic single-UPDATE v2 pre-seal. When a v2
        // envelope field changed on an already-verified session-owned row whose
        // bound key still matches the active session signer, sign the post-
        // update row before the single `UPDATE memories` so the `#10012` AFTER
        // UPDATE trigger sees `SealDecision::AlreadySealed` and `#10040`
        // records exactly one `Op::Update` attestation. Tampered, unsigned,
        // foreign, unanchored, unstable-`created_at`, or revoked/rebound rows
        // never take this path and remain governed by the trigger funnel.
        let mut pre_sealed_meta: Option<serde_json::Value> = None;
        if attest_entitled.write_signature.is_none()
            && !update_agent_id.is_empty()
            && crate::identity::session_signer::covers(update_agent_id)
            && let Some(keypair) = crate::identity::session_signer::session_keypair()
            && crate::identity::attest::created_at_is_storage_stable(&existing.created_at)
            && crate::identity::session_signer::verify_row_seal(&existing).is_verified()
            && crate::storage::agent_pubkey(conn, update_agent_id)
                .ok()
                .flatten()
                .and_then(|bound| crate::identity::keypair::canonical_public_base64(&bound).ok())
                .is_some_and(|bound_canon| {
                    bound_canon == crate::identity::keypair::encode_public_base64(&keypair.public)
                })
        {
            let json_patch_preserved_keys = [
                crate::models::mcp_names::AGENT_ID,
                crate::META_KEY_DERIVED_FROM,
                crate::META_KEY_CONSOLIDATED_FROM_AGENTS,
                crate::models::sentinels::META_CONTENT_PRINCIPAL,
                crate::models::field_names::AGENT_PUBKEY,
                crate::models::field_names::PUBKEY_BOUND_AT,
            ];
            let mut post_mem = projected.as_ref().unwrap_or(&governed).clone();
            if let (Some(existing_obj), Some(post_obj)) = (
                existing.metadata.as_object(),
                post_mem.metadata.as_object_mut(),
            ) {
                for key in json_patch_preserved_keys {
                    if let Some(val) = existing_obj.get(key) {
                        if val.is_null() {
                            post_obj.remove(key);
                        } else {
                            post_obj.insert(key.to_string(), val.clone());
                        }
                    }
                }
            }
            let before_redact = (
                post_mem.title.clone(),
                post_mem.content.clone(),
                post_mem.tags.clone(),
            );
            crate::identity::attest::redact_before_sign(&mut post_mem);
            if (&post_mem.title, &post_mem.content, &post_mem.tags)
                == (&before_redact.0, &before_redact.1, &before_redact.2)
                && let Ok(sig) =
                    crate::identity::attest::sign_memory_write(&keypair, &post_mem, update_agent_id)
            {
                use base64::Engine as _;
                let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&sig);
                let mut stamped_meta = metadata.clone();
                if let Some(obj) = stamped_meta.as_object_mut() {
                    obj.insert(
                        crate::models::field_names::ATTEST_LEVEL.to_string(),
                        serde_json::Value::String(
                            crate::identity::verify::AttestLevel::AgentAttested
                                .as_str()
                                .to_string(),
                        ),
                    );
                    obj.insert(
                        crate::models::field_names::WRITE_SIGNATURE.to_string(),
                        serde_json::Value::String(sig_b64),
                    );
                }
                if crate::validate::validate_metadata(&stamped_meta).is_ok()
                    && crate::identity::attest::admit_attested_write_sync(
                        &crate::storage::attest_admission::SqliteAttestConn(conn),
                        update_agent_id,
                        &post_mem.created_at,
                        &sig,
                    )
                    .is_ok()
                {
                    pre_sealed_meta = Some(stamped_meta);
                }
            }
        }
        let metadata = pre_sealed_meta.as_ref().unwrap_or(metadata);

        let tags_json = serde_json::to_string(tags)?;
        let metadata_json = serde_json::to_string(metadata)?;
        let review_due_at_col = extract_review_due_at(metadata);
        let now = crate::models::write_clock::WriteClock::now()?.canonical();

        // #228 Commit B — at-rest content encryption on the in-place update
        // path. Seal the effective NEW content (post-merge) to the per-agent
        // key when enabled; the `content` column then holds the placeholder
        // and `encrypted_envelope` the ciphertext. When disabled (default),
        // `sealed` is None so we write the plaintext verbatim and set the
        // envelope to NULL (clearing any stale ciphertext under encryption-off
        // — byte-identical to the pre-wiring path where the column was always
        // NULL). Both columns are SET together so content + envelope can never
        // desynchronize.
        //
        // v1.0.0 #2383 (N1) — the seal key is the agent id the row will RETAIN,
        // resolved the same way the SQL below resolves it: `json_patch(?10,
        // <existing agent_id/derived_from/consolidated_from_agents>)` overlays
        // the STORED row's provenance on top of the patch (existing-wins,
        // #2106), so a patch that carries a different agent_id — or omits the
        // key entirely — must NOT change which per-agent key the ciphertext is
        // sealed to. Pre-#2383 this read the patch's metadata, so an omitting
        // patch sealed to `""` (a hard fail-closed error on an encrypted
        // deployment) and a differing one produced the #2383 unreadable row.
        let update_sealed = seal_content_guarded_bound(conn, new_content, update_agent_id, id)?;
        let update_content_to_store = update_sealed
            .as_ref()
            .map_or(new_content, |(_, ph)| ph.as_str());
        let update_encrypted_envelope: Option<&[u8]> =
            update_sealed.as_ref().map(|(env, _)| env.as_slice());

        // Ultrareview #354: rely on the UNIQUE INDEX on (title, namespace)
        // to enforce collision atomically at the DB layer. The previous
        // check-then-update sequence had a race — another transaction
        // could insert a colliding row between the SELECT and the UPDATE,
        // and the UPDATE would surface as a generic SQLite constraint
        // error to the caller. Now the collision check is inline: the
        // UPDATE fails with a well-scoped UniqueViolation, and we re-
        // query the colliding row's id only on that specific error for
        // the friendly message.
        //
        // v0.7.0 Provenance Gap 1 (#884) — UPDATE re-asserts
        // `expected_version` atomically and bumps `version + 1` on
        // success so a racing caller that read the SAME expected_version
        // sees a CONFLICT (their WHERE clause no longer matches the
        // bumped value). When `expected_version` is NULL the
        // `?12 IS NULL` predicate short-circuits the gate.
        // v0.7.0 Provenance Gap 2 (#906) — `source_uri` is an opt-in patch
        // field. When `None`, the COALESCE keeps the stored value (a
        // patch that doesn't touch source_uri must NOT blank it out).
        // When `Some(uri)`, the row's source_uri is rewritten verbatim
        // (rename / scheme migration / bad-data correction).
        // #1725 (v0.8.0) — lossless default update path. The
        // archive-of-prior-content + the in-place UPDATE must run atomically
        // so a mid-failure — or a version-conflict UPDATE that matches 0 rows
        // — rolls BOTH back, leaving the OLD content live (no orphan archive
        // row). The prior content is snapshotted BEFORE the UPDATE overwrites
        // it, under `archive_reason='in_place_edit'` with the SAME memory_id,
        // and ONLY when title/content actually changed (metadata / tag /
        // priority patches don't touch content, so they don't archive).
        //
        // Transaction-aware: some callers already hold an open transaction —
        // the synthesis merge path (`src/mcp/tools/store/synthesis.rs`) wraps
        // candidate updates + provenance rows in ONE `BEGIN IMMEDIATE`. A
        // nested `BEGIN` there fails with "cannot start a transaction within a
        // transaction", so we open our own tx ONLY when none is active
        // (`is_autocommit()` is true only outside a transaction); when the
        // caller owns the tx, the archive + UPDATE run inside it and the
        // caller's commit/rollback covers atomicity. #3152 — that join is what
        // lets a caller fold a lifecycle transition into the SAME transaction.
        connection::in_write_txn(conn, || -> Result<(bool, bool)> {
            if content_changed {
                archive_memory_insert_only(
                    conn,
                    id,
                    crate::models::field_names::ARCHIVE_REASON_IN_PLACE_EDIT,
                )?;
            }
            // #2106 review items 1+2 — preserve the immutable provenance keys
            // (agent_id + the consolidation derived_from / consolidated_from_agents
            // arrays) across the in-place metadata overwrite, mirroring both the
            // `insert` ON CONFLICT arm (#1784) and the postgres
            // `update_with_expected_version_once` CASE overlay so effective
            // protection is IDENTICAL across backends. `json_patch(?10, <existing
            // provenance>)` overlays the OLD row's provenance object on top of the
            // patch (existing-wins) — the bare-column reference `metadata` inside
            // `json_each` resolves to the pre-UPDATE value in a SQLite UPDATE. This
            // closes the omission-erasure hole (#2106 item 2): a full-object
            // metadata patch that OMITS agent_id no longer silently WIPES the
            // stored author — it is preserved (erasure being strictly worse than
            // a rewrite, which the clause-2 gate above already refuses).
            let update_res = conn.execute(
                "UPDATE memories SET tier=?1, namespace=?2, title=?3, content=?4, tags=?5, priority=?6, confidence=?7, updated_at=?8, expires_at=?9,
                    metadata = json_patch(
                        ?10,
                        COALESCE(
                            -- #2941 — same reserved set as the insert funnel: a
                            -- full-object metadata patch that OMITS the pubkey pair
                            -- must not silently unbind the agent's key either.
                            (SELECT json_group_object(key, value)
                             FROM json_each(metadata)
                             WHERE key IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')),
                            '{}'
                        )
                    ),
                    source_uri = COALESCE(?11, source_uri), encrypted_envelope=?14, valid_until = COALESCE(?15, valid_until),
                    authority_origin = ?19, falsifiers = ?20, review_due_at = ?21,
                    embedding = CASE WHEN ?17 OR title IS NOT ?3 OR content IS NOT ?4 OR encrypted_envelope IS NOT ?18 THEN NULL ELSE embedding END,
                    embedding_dim = CASE WHEN ?17 OR title IS NOT ?3 OR content IS NOT ?4 OR encrypted_envelope IS NOT ?18 THEN NULL ELSE embedding_dim END,
                    embedding_space = CASE WHEN ?17 OR title IS NOT ?3 OR content IS NOT ?4 OR encrypted_envelope IS NOT ?18 THEN NULL ELSE embedding_space END,
                    version = MIN(version, 9223372036854775806) + 1
                 WHERE id=?12 AND (?13 IS NULL OR version = ?13) AND version < ?16",
                params![effective_tier.as_str(), namespace, new_title, update_content_to_store, tags_json, priority, confidence, now, expires_at, metadata_json, source_uri, id, expected_version, update_encrypted_envelope, valid_until, i64::MAX, content_changed, pre_envelope, effective_authority_origin.as_str(), after_falsifiers_json, review_due_at_col],
            );
            match update_res {
                Ok(0) => {
                    // #4371 — parity with the postgres checked add: a counter at
                    // `i64::MAX` cannot move, so the edit is REFUSED (the tx rolls
                    // back, the row is unchanged) instead of succeeding while the
                    // `If-Match` token stays frozen and stops fencing a lost update.
                    if let Some(e) =
                        version_repair_4371::exhausted_counter(conn, id, expected_version)?
                    {
                        return Err(e.into());
                    }
                    // Either the row vanished between SELECT and UPDATE, or
                    // the version drifted (racing writer slipped in). When
                    // expected_version was supplied, re-read so the CONFLICT
                    // envelope carries the current stored value. Returning an
                    // Err here rolls the tx back, reverting the archive so a
                    // version-conflict snapshots nothing.
                    if let Some(expected) = expected_version {
                        let current_version: Option<i64> = conn
                            .query_row(
                                "SELECT version FROM memories WHERE id = ?1",
                                params![id],
                                |r| r.get(0),
                            )
                            .ok();
                        if let Some(current) = current_version {
                            return Err(VersionConflict {
                                id: id.to_string(),
                                expected,
                                current,
                            }
                            .into());
                        }
                    }
                    Ok((false, false))
                }
                Ok(_) => {
                    // APPEND-ONLY-SANCTIONED (#1823 G6) — COW SUPERSEDE: the
                    // in-place UPDATE (same id) is the convergence-proven
                    // path-a supersede. Append ONE identity-only SUPERSEDE leaf
                    // in THIS tx; prior content lives only in the in_place_edit
                    // archive snapshot above, never in the leaf.
                    crate::revisions::emit_revision_leaf_if_enabled(
                        conn,
                        id,
                        crate::revisions::RecordKind::Supersede,
                        expected_version,
                        namespace,
                        Some(update_agent_id).filter(|s| !s.is_empty()),
                        &now,
                    )?;
                    // #10830 (`S3-P1-2`) — atomic in-tx `memory.updated` audit row.
                    let audit_actor = if update_agent_id.is_empty() {
                        crate::identity::sentinels::DAEMON_PRINCIPAL
                    } else {
                        update_agent_id
                    };
                    crate::storage::coordination_audit::emit_in_tx(
                        conn,
                        crate::signed_events::event_types::MEMORY_UPDATED,
                        audit_actor,
                        &[id, namespace, new_title],
                    )?;
                    Ok((true, content_changed))
                }
                Err(rusqlite::Error::SqliteFailure(err, message))
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    let other: Option<String> = conn
                        .query_row(
                            "SELECT id FROM memories WHERE title = ?1 AND namespace = ?2 AND id != ?3",
                            params![new_title, namespace, id],
                            |r| r.get(0),
                        )
                        .ok();
                    if let Some(other_id) = other {
                        // #962 typed envelope — UniqueConflict surfaces as
                        // `MemoryError::Conflict` (HTTP 409).
                        return Err(anyhow::Error::new(StorageError::UniqueConflict {
                            reason: format!(
                                "title '{new_title}' already exists in namespace '{namespace}' (memory {other_id})"
                            ),
                        }));
                    }
                    let sqlite_err = rusqlite::Error::SqliteFailure(err, message);
                    let is_projection_guard = matches!(
                        &sqlite_err,
                        rusqlite::Error::SqliteFailure(_, Some(text))
                            if text.contains(AGENT_PROJECTION_GUARD_PREFIX)
                    );
                    if pre_sealed_meta.is_some()
                        && !is_funnel_refusal_sqlite(&sqlite_err)
                        && !is_projection_guard
                    {
                        return Err(crate::errors::refusal(format!(
                            "{}: {SEAL_PERSIST_FAILED_DETAIL}",
                            crate::identity::session_signer::SEAL_REFUSAL_PREFIX
                        )));
                    }
                    // #8341: keep the SQLite failure as the source so a v102
                    // guard's RAISE(ABORT) message (it names the repair) reaches
                    // the caller instead of being dropped (per ERRORS-11).
                    Err(anyhow::Error::new(sqlite_err)
                        .context("update failed with constraint violation"))
                }
                Err(e) => {
                    if pre_sealed_meta.is_some() && !is_funnel_refusal_sqlite(&e) {
                        return Err(crate::errors::refusal(format!(
                            "{}: {SEAL_PERSIST_FAILED_DETAIL}",
                            crate::identity::session_signer::SEAL_REFUSAL_PREFIX
                        )));
                    }
                    Err(e.into())
                }
            }
        })
    })
}
