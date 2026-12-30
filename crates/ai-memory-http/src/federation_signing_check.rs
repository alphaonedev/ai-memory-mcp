// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation `/sync/push` signing-verification + postgres-SAL receive path.
//!
//! Extracted from [`super::federation_receive`] under issue #650.
//! Submodules under `federation_signing_check/` keep every file `<= 1,000` LOC
//! with a strictly acyclic dependency graph; static ratchet-pinned symbols
//! (`probe_principal`, `receive_principal`, `sync_push_via_store` /
//! `record_stop_status`, `BUNDLE`, `cred`, and `verify_arm_tests`) stay here.

#[cfg(feature = "sal")]
mod fleet_control;
mod nonce;
#[cfg(feature = "sal")]
mod push_archives_meta;
#[cfg(feature = "sal")]
mod push_governance;
#[cfg(feature = "sal")]
mod push_graph;
#[cfg(feature = "sal")]
mod push_memories;
#[cfg(feature = "sal")]
mod push_types;
mod verify;

#[cfg(test)]
mod fed_p2d_credential_resolution_tests;
#[cfg(all(test, feature = "sal"))]
mod sal_boundary_961_tests;

pub(crate) use nonce::NonceAuthority;
#[cfg(test)]
pub(super) use verify::canonical_get_bytes;
pub use verify::{
    ALLOW_UNENROLLED_PEERS_ENV, REQUIRE_PEER_ENROLLMENT_ENV, allow_unenrolled_peers_enabled,
    require_peer_enrollment_enabled,
};
pub(super) use verify::{GetSignatureOutcome, ResolvedPeerKey};

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const REQUIRE_PEER_ENROLLMENT_ENV_FOR_TEST: &str = REQUIRE_PEER_ENROLLMENT_ENV;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const ALLOW_UNENROLLED_PEERS_ENV_FOR_TEST: &str = ALLOW_UNENROLLED_PEERS_ENV;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn allow_unenrolled_peers_enabled_for_test() -> bool {
    allow_unenrolled_peers_enabled()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn require_peer_enrollment_enabled_for_test() -> bool {
    require_peer_enrollment_enabled()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn allow_unenrolled_peers_value_enabled_for_test(v: &str) -> bool {
    crate::models::security_floor_flags::allow_unenrolled_peers_value_enabled(v)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn peer_enrollment_value_enabled_for_test(v: &str) -> bool {
    crate::models::security_floor_flags::peer_enrollment_value_enabled(v)
}

use axum::http::HeaderMap;
use axum::response::Response;
#[cfg(feature = "sal")]
use axum::{Json, http::StatusCode, response::IntoResponse};
use ed25519_dalek::VerifyingKey;
#[cfg(feature = "sal")]
use serde_json::json;

use crate::federation::identity::chain::{CHAIN_HEADER, CertChain, DEFAULT_MAX_CHAIN_DEPTH};
use crate::federation::identity::credential::{CREDENTIAL_HEADER, SignedCredential};
use crate::federation::identity::suite_credential::{CREDENTIAL_PREFIX_V2, SignedSuiteCredential};
use crate::federation::signing as fed_signing;
#[cfg(feature = "sal")]
use crate::models::field_names;
#[cfg(feature = "sal")]
use crate::validate;
use ai_memory_federation::identity_fed::trust_bundle::TrustBundle;

#[cfg(feature = "sal")]
use super::AppState;
#[cfg(feature = "sal")]
use super::federation_receive::{SyncPushBody, check_sender_clock_skew, extract_peer_id};

/// #2447 / #1934 (CWE-284) — resolve a stored row's namespace by id for the
/// postgres receive twin's namespace-scope gates, BYPASSING the #910
/// `scope=private` SAL visibility filter.
///
/// [`crate::store::postgres::PostgresStore::get`] deliberately folds a
/// visibility denial into [`crate::store::StoreError::NotFound`] so the trait
/// never leaks existence to a caller lacking read permission. That is correct
/// for a tenant read and FATAL here: a tenant-scoped context would report a
/// hidden foreign row as "no such row", which is exactly the fail-OPEN input
/// the scope gates must never see — `Ok(None)` MUST mean "provably no local
/// row". The federation receive path is a peer/operator surface, never a
/// tenant-facing handler, and the resolved value is used ONLY to render a
/// REFUSAL decision: the row itself is never returned to the peer. This mirrors
/// the sqlite twin, which reads through the unscoped `db::get`.
///
/// `Ok(None)` = provably no row. `Err(_)` = unresolvable; every caller MUST
/// fail closed (skip the item) rather than treat it as absent.
///
/// ## #2488 — a SCALAR projection, never `get`
///
/// This routes through [`crate::store::MemoryStore::namespace_by_id`] (`SELECT
/// namespace, version FROM memories WHERE id = $1`) rather than
/// `MemoryStore::get` (`SELECT *`). Two reasons, both of which were live
/// defects before #2488, and both documented in full on the trait method:
/// the `SELECT *` shipped the embedding vector + stored `tsv` + full content +
/// `encrypted_envelope` per probed id to learn one string, and — the
/// load-bearing one — the full-row mapper is pinned to
/// `DecryptFailurePolicy::FailClosed`, so a row whose at-rest envelope will not
/// open on this node returned `Err`, landing in this gate's fail-closed arm and
/// making that row PERMANENTLY un-erasable by federation with no operator
/// escape hatch. `SELECT namespace` cannot fail for the decrypt reason at all.
#[cfg(feature = "sal")]
fn federation_probe_ctx(probe_principal: String) -> crate::store::CallerContext {
    crate::store::CallerContext::for_admin(probe_principal)
}

/// #3075 — the operator context the postgres federation-RECEIVE APPLY lanes use
/// for their SAL writes.
///
/// ## Why `for_admin` (privacy bypass) and not `for_agent`
///
/// This is a PARITY requirement, not a convenience. The sqlite twin
/// ([`super::federation_receive::sync_push`]) applies every one of these lanes
/// through the RAW `db::*` free functions — `db::set_namespace_standard`,
/// `db::clear_namespace_standard`, `db::archive_memory`, `db::restore_archived`,
/// `db::upsert_pending_action` — none of which consult a caller identity at all.
/// The federation authorization on those lanes is the PEER-SCOPE gate
/// (`receive_auth::inbound_*_authorized`, #2447/#2478/#2479) plus the per-lane
/// crypto attestation, NOT the local owner/tenant gate.
///
/// Several postgres trait methods DO carry a local caller-owns gate for their
/// TENANT-facing surfaces (`clear_namespace_standard`'s #1777/#2545 owner gate,
/// `archive_by_ids`' #3193 caller-owns gate, `archive_restore`'s #3271 twin).
/// Routing a federated apply through a tenant-scoped context would make the pg
/// receiver refuse rows the sqlite receiver applies — a SILENT cross-backend
/// divergence in exactly the direction #2488 warns about (a lane confined on one
/// funnel only), whose visible symptom is two peers answering `get_standard`
/// with different governance. So the federated apply runs with the bypass and
/// the peer-scope gate stays the sole authorization, byte-for-byte as on sqlite.
///
/// This adds NO reach a peer did not already have: every call site below runs
/// AFTER the lane's `receive_auth` verdict, and `/sync/push` is a peer/operator
/// surface (the #238 envelope gate + #29 signature + #30 nonce + #43 enrollment
/// all precede this funnel), never a tenant-facing handler. The principal is the
/// attested sender so the write is attributable in the audit trail.
#[cfg(feature = "sal")]
fn federation_apply_ctx(receive_principal: String) -> crate::store::CallerContext {
    crate::store::CallerContext::for_admin(receive_principal)
}

#[cfg(feature = "sal")]
pub(super) async fn sync_push_via_store(
    app: AppState,
    headers: HeaderMap,
    body: SyncPushBody,
    authenticated_peer: Option<String>,
) -> Response {
    if let Err(e) = validate::validate_agent_id(&body.sender_agent_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("invalid sender_agent_id: {e}")})),
        )
            .into_response();
    }
    let cap = app.max_page_size;
    if body.memories.len() > cap
        || body.deletions.len() > cap
        || body.archives.len() > cap
        || body.restores.len() > cap
        || body.pendings.len() > cap
        || body.pending_decisions.len() > cap
        || body.namespace_meta.len() > cap
        || body.namespace_meta_clears.len() > cap
        || body.links.len() > cap
        || body.embeddings.len() > cap
        || body.signals.len() > cap
        || body.action_transitions.len() > cap
        || body.checkpoints.len() > cap
        || body.fleet_record_stops.len() > cap
        || body.rewind_intents.len() > cap
        || body.lineage_records.len() > cap
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("sync_push limited to {cap} entries per subcollection")
            })),
        )
            .into_response();
    }

    let ctx = crate::store::CallerContext::for_agent(body.sender_agent_id.clone());
    let probe_ctx = federation_probe_ctx(body.sender_agent_id.clone());
    let apply_ctx = federation_apply_ctx(body.sender_agent_id.clone());
    let inbox_wake_ctx = federation_apply_ctx(body.sender_agent_id.clone());
    let peer_header_owned = extract_peer_id(&headers).map(str::to_string);
    let attest_cfg = crate::federation::peer_attestation::PeerAttestationConfig::from_env();
    let require_push_ns_scope =
        crate::federation::receive_auth::require_push_namespace_scope_enabled();
    let by_id_needs_stored = crate::federation::receive_auth::peer_declares_namespace_scope(
        peer_header_owned.as_deref(),
        &attest_cfg,
    );

    let (rewind_intents_failed, fleet_record_stops_failed) =
        match fleet_control::process_fleet_control(
            &app,
            &body,
            peer_header_owned.as_deref(),
            &attest_cfg,
            require_push_ns_scope,
            by_id_needs_stored,
            &probe_ctx,
        )
        .await
        {
            fleet_control::FleetControlOutcome::Respond(resp) => return resp,
            fleet_control::FleetControlOutcome::Continue {
                rewind_failed,
                stops_failed,
            } => (rewind_failed, stops_failed),
        };

    match app.store.record_stop_status(&ctx).await {
        Ok(st) if st.stopped => {
            return super::postgres_gate::store_err_to_response(
                crate::store::StoreError::Stopped {
                    issued_by: st.issued_by,
                    scope: st.scope,
                },
            );
        }
        Ok(_) => {}
        Err(crate::store::StoreError::UnsupportedCapability { .. }) => {}
        Err(e) => return super::postgres_gate::store_err_to_response(e),
    }
    if let Err(e) = crate::audit::audit_trail_gate() {
        return super::postgres_gate::store_err_to_response(
            crate::store::StoreError::AuditTrailUnavailable { reason: e.reason },
        );
    }

    check_sender_clock_skew(&body.sender_agent_id, &body);
    let ns_scope_needs_existing =
        crate::federation::receive_auth::inbound_write_needs_existing_namespace(
            peer_header_owned.as_deref(),
            &attest_cfg,
        );
    let ns_gate_enabled = crate::federation::receive_auth::inbound_namespace_gate_enabled(
        &attest_cfg,
        require_push_ns_scope,
    );

    let env = push_types::PushEnv {
        app: &app,
        body: &body,
        ctx: &ctx,
        probe_ctx: &probe_ctx,
        apply_ctx: &apply_ctx,
        inbox_wake_ctx: &inbox_wake_ctx,
        peer_header: peer_header_owned.as_deref(),
        authenticated_peer: authenticated_peer.as_deref(),
        attest_cfg: &attest_cfg,
        require_push_ns_scope,
        ns_scope_needs_existing,
        ns_gate_enabled,
        by_id_needs_stored,
    };
    let mut counters = push_types::PushCounters::default();

    // #10830 (`NHI-P1-6`) — apply signed `lineage_records[]` BEFORE `memories[]`
    // so rotated keys are bound before verifying `memories[]`; retry any
    // `DeferredUnregistered` records once after `memories[]`.
    let sorted_lineage = crate::identity::lineage::sort_wire_lineage_records(&body.lineage_records);
    let deferred_lineage =
        push_types::apply_lineage_records(&env, &sorted_lineage, &mut counters, true).await;

    if let Some(resp) = push_memories::apply_memories(&env, &mut counters).await {
        return resp;
    }
    if !deferred_lineage.is_empty() {
        let _ =
            push_types::apply_lineage_records(&env, &deferred_lineage, &mut counters, false).await;
    }
    push_graph::apply_deletions(&env, &mut counters).await;
    push_graph::apply_links(&env, &mut counters).await;
    push_graph::apply_signals(&env, &mut counters).await;
    push_graph::apply_action_transitions(&env, &mut counters).await;
    push_governance::apply_pendings(&env, &mut counters).await;
    push_governance::apply_pending_decisions(&env, &mut counters).await;
    push_governance::apply_checkpoints(&env, &mut counters).await;
    push_archives_meta::apply_archives_and_restores(&env, &mut counters).await;
    push_archives_meta::apply_namespace_meta(&env, &mut counters).await;

    push_types::spawn_deferred_embedding_refresh_via_store(&app, &ctx, counters.deferred_embed);
    let unsupported_on_postgres = 0usize;

    (
        StatusCode::OK,
        Json(json!({
            "applied": counters.applied,
            "deleted": counters.deleted,
            "archived": counters.archived,
            "pendings_applied": counters.pendings_applied,
            "pending_decisions_applied": counters.pending_decisions_applied,
            "checkpoints_applied": counters.checkpoints_applied,
            "checkpoints_conflicted": counters.checkpoints_conflicted,
            "lineage_records_applied": counters.lineage_records_applied,
            "lineage_records_noop": counters.lineage_records_noop,
            "lineage_records_rejected": counters.lineage_records_rejected,
            "restored": counters.restored,
            "links_applied": counters.links_applied,
            "signals_applied": counters.signals_applied,
            "action_transitions_applied": counters.action_transitions_applied,
            "namespace_meta_applied": counters.namespace_meta_applied,
            "namespace_meta_cleared": counters.namespace_meta_cleared,
            "namespace_meta_refused": counters.namespace_meta_refused,
            "noop": counters.noop,
            (crate::handlers::MERGE_BARRIER_DROPPED_FIELD): counters.merge_barrier_dropped,
            (crate::handlers::SKIPPED_FIELD): counters.skipped,
            (crate::handlers::QUOTA_REFUSED_FIELD): counters.quota_refused,
            (crate::handlers::ATTESTATION_REJECTIONS_FIELD): crate::handlers::federation_receive::rejections_in_wire_order(&counters.attestation_rejections),
            (crate::handlers::UNSUPPORTED_ON_POSTGRES_FIELD): unsupported_on_postgres,
            (field_names::REWIND_INTENTS_FAILED): rewind_intents_failed,
            (field_names::FLEET_RECORD_STOPS_FAILED): fleet_record_stops_failed,
            "dry_run": body.dry_run,
            "receiver_agent_id": body.sender_agent_id,
            (field_names::STORAGE_BACKEND): "postgres",
            "note": "every /sync/push subcollection round-trips via the SAL trait on \
                     this backend (#3075): memories / deletions / links / signals / \
                     action_transitions / archives / restores / namespace_meta / \
                     namespace_meta_clears / checkpoints / pendings / \
                     pending_decisions",
        })),
    )
        .into_response()
}

/// v0.7.0 FED-P2d — process-wide federation trust bundle, loaded once
/// from the environment on first verify and cached for the daemon's
/// lifetime. An empty bundle (no `AI_MEMORY_FED_TRUST_BUNDLE_DIR`, a
/// missing dir, or a dir with no valid issuer keys) is the signal to
/// fall through to the legacy per-peer `.pub` enrolment path, so a
/// node that has not adopted CA-rooted credentials behaves exactly as
/// it did pre-P2. A load error is logged once and treated as empty
/// (never partitions a federation pair on a misconfigured bundle dir).
///
/// FED-P3 replaces this boot-once cache with an `AppState`-threaded,
/// `#10830` (`DIST/SRE-P2-3`) — snapshot the process-wide reloadable
/// [`TrustBundle`] (`RwLock<Arc<TrustBundle>>`). Issuer CA additions,
/// rotations, and revocations now take effect live on `SIGHUP` or periodic
/// renewal without restarting the daemon.
fn cached_trust_bundle() -> std::sync::Arc<TrustBundle> {
    ai_memory_federation::identity_fed::trust_bundle::current_trust_bundle()
}

/// v0.7.0 FED-P2d — resolve the Ed25519 verifying key the receiver
/// should check a peer's `X-Memory-Sig` against.
///
/// Precedence:
///   1. **CA-rooted credential** — when the trust bundle is non-empty
///      AND the peer presented an `X-Memory-Cred` header that the
///      bundle can verify AND the credential's subject binds to the
///      claimed `X-Peer-Id`, use the credential's subject key.
///   2. **Legacy per-peer enrolment** — otherwise fall through to the
///      historical on-disk `.pub` key for the peer-id.
///
/// Credential verification NEVER hard-fails the request here: any
/// parse / trust / binding failure logs a WARN and returns the legacy
/// key (or `None`), so a transient or malformed credential can never
/// partition a federation pair that also has a legacy enrolled key.
/// The enforcement matrix in the caller still decides the outcome from
/// the `(sig_header, resolved_key)` pair — this function only swaps the
/// key *source*, leaving the four-arm policy untouched.
fn load_disk_peer_key_in_dir(
    peer_id: Option<&str>,
    key_dir_override: Option<&std::path::Path>,
) -> Option<ResolvedPeerKey> {
    let pid = peer_id?;
    let ed_vk = match key_dir_override {
        Some(dir) => crate::identity::keypair::load(pid, dir)
            .ok()
            .map(|kp| kp.public),
        None => crate::governance::audit::load_daemon_verifying_key(pid)
            .ok()
            .flatten(),
    };
    let pq_pk = match key_dir_override {
        Some(dir) => crate::identity::mldsa87::load_public(pid, dir).ok(),
        None => crate::identity::keypair::default_key_dir()
            .ok()
            .and_then(|dir| crate::identity::mldsa87::load_public(pid, &dir).ok()),
    };
    match (ed_vk, pq_pk) {
        (Some(ed25519), Some(mldsa87)) => Some(ResolvedPeerKey::Hybrid { ed25519, mldsa87 }),
        (None, Some(mldsa87)) => Some(ResolvedPeerKey::MlDsa87(mldsa87)),
        (Some(ed25519), None) => Some(ResolvedPeerKey::Ed25519(ed25519)),
        (None, None) => None,
    }
}

fn peer_has_disk_mldsa87(
    peer_id: Option<&str>,
    key_dir_override: Option<&std::path::Path>,
) -> bool {
    let Some(pid) = peer_id.filter(|s| !s.is_empty()) else {
        return false;
    };
    match key_dir_override {
        Some(dir) => crate::identity::mldsa87::load_public(pid, dir).is_ok(),
        None => crate::identity::keypair::default_key_dir()
            .ok()
            .and_then(|dir| crate::identity::mldsa87::load_public(pid, &dir).ok())
            .is_some(),
    }
}

/// Outcome of verifying a presented `X-Memory-Cred` header (`v1` or `v2=`).
/// Distinguishes an explicit PQC anti-downgrade refusal (which MUST fail closed
/// to `None` under every posture, never falling back to a legacy `.pub` key)
/// from ordinary parse/verify failures.
enum CredResolveOutcome {
    Verified(ResolvedPeerKey),
    PqcDowngradeRefused,
    Failed,
}

fn verify_v2_suite_credential_key(
    cred_value: &str,
    peer_id: Option<&str>,
    bundle: &TrustBundle,
    now_unix: i64,
    key_dir_override: Option<&std::path::Path>,
) -> CredResolveOutcome {
    use ai_memory_federation::identity_fed::credential::CredentialError;
    use ai_memory_security::identity::suite::SuiteId;

    let signed = match SignedSuiteCredential::from_header_value(cred_value) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                tag = e.tag(),
                peer_id = %peer_id.unwrap_or(""),
                "sync: v2 X-Memory-Cred malformed"
            );
            return CredResolveOutcome::Failed;
        }
    };
    let cred = match bundle.verify_suite_credential_for_enrolled(&signed, now_unix) {
        Ok(c) => c,
        Err(CredentialError::UnknownSuite(tag))
            if bundle.issuer_has_mldsa87(&signed.credential().issuer_id) =>
        {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                suite_tag = tag,
                issuer_id = %signed.credential().issuer_id,
                peer_id = %peer_id.unwrap_or(""),
                "H-6: v2 X-Memory-Cred classical downgrade refused fail-closed for ML-DSA-87 enrolled issuer"
            );
            return CredResolveOutcome::PqcDowngradeRefused;
        }
        Err(e) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                tag = e.tag(),
                peer_id = %peer_id.unwrap_or(""),
                "sync: v2 X-Memory-Cred failed enrolled trust-bundle verification"
            );
            return CredResolveOutcome::Failed;
        }
    };
    if peer_id != Some(cred.subject_agent_id.as_str()) {
        tracing::warn!(
            target: crate::federation::SIGNING_TRACE_TARGET,
            peer_id = %peer_id.unwrap_or(""),
            cred_subject = %cred.subject_agent_id,
            "sync: v2 X-Memory-Cred subject does not match X-Peer-Id"
        );
        return CredResolveOutcome::Failed;
    }
    if cred.subject_suite == SuiteId::Ed25519Sha256
        && peer_has_disk_mldsa87(peer_id, key_dir_override)
    {
        tracing::warn!(
            target: crate::federation::SIGNING_TRACE_TARGET,
            peer_id = %peer_id.unwrap_or(""),
            "H-6: classical-subject v2 X-Memory-Cred refused fail-closed because peer has enrolled .mldsa87.pub on disk"
        );
        return CredResolveOutcome::PqcDowngradeRefused;
    }
    let resolved = match cred.subject_suite {
        SuiteId::Ed25519Sha256 => {
            let Ok(arr): Result<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH], _> =
                cred.subject_pubkey.as_slice().try_into()
            else {
                return CredResolveOutcome::Failed;
            };
            VerifyingKey::from_bytes(&arr)
                .ok()
                .map(ResolvedPeerKey::Ed25519)
        }
        SuiteId::MlDsa87 => Some(ResolvedPeerKey::MlDsa87(cred.subject_pubkey)),
        SuiteId::HybridEd25519MlDsa87 => {
            if cred.subject_pubkey.len() != crate::identity::mldsa87::HYBRID_PUBLIC_KEY_LEN {
                return CredResolveOutcome::Failed;
            }
            let Ok(ed_arr): Result<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH], _> =
                cred.subject_pubkey[..ed25519_dalek::PUBLIC_KEY_LENGTH].try_into()
            else {
                return CredResolveOutcome::Failed;
            };
            VerifyingKey::from_bytes(&ed_arr).ok().map(|ed25519| {
                let mldsa87 = cred.subject_pubkey[ed25519_dalek::PUBLIC_KEY_LENGTH..].to_vec();
                ResolvedPeerKey::Hybrid { ed25519, mldsa87 }
            })
        }
        _ => None,
    };
    resolved.map_or(CredResolveOutcome::Failed, CredResolveOutcome::Verified)
}

#[cfg(test)]
pub(super) fn resolve_peer_verifying_key(
    headers: &HeaderMap,
    peer_id: Option<&str>,
    bundle: &TrustBundle,
    now_unix: i64,
) -> Option<VerifyingKey> {
    resolve_peer_key(headers, peer_id, bundle, now_unix).and_then(|k| k.ed25519_key())
}

fn resolve_peer_key(
    headers: &HeaderMap,
    peer_id: Option<&str>,
    bundle: &TrustBundle,
    now_unix: i64,
) -> Option<ResolvedPeerKey> {
    resolve_peer_key_with_posture(
        headers,
        peer_id,
        bundle,
        now_unix,
        crate::security_profile::is_asi_hard(),
    )
}

/// `#10521` Phase 3 — posture-parameterized suite-aware peer key resolver.
/// Supports `v2=` [`SignedSuiteCredential`] (`Ed25519` / `MlDsa87` / `Hybrid`),
/// legacy `v1` [`SignedCredential`], and per-peer `.pub` / `.mldsa87.pub`
/// enrollment files on disk.
pub fn resolve_peer_key_with_posture(
    headers: &HeaderMap,
    peer_id: Option<&str>,
    bundle: &TrustBundle,
    now_unix: i64,
    asi_hard: bool,
) -> Option<ResolvedPeerKey> {
    resolve_peer_key_with_posture_in_dir(headers, peer_id, bundle, now_unix, asi_hard, None)
}

pub(crate) fn resolve_peer_key_with_posture_in_dir(
    headers: &HeaderMap,
    peer_id: Option<&str>,
    bundle: &TrustBundle,
    now_unix: i64,
    asi_hard: bool,
    key_dir_override: Option<&std::path::Path>,
) -> Option<ResolvedPeerKey> {
    let cred_presented = headers.contains_key(CREDENTIAL_HEADER);
    crate::metrics::record_federation_inbound_cred(cred_presented);

    if !bundle.is_empty() && cred_presented {
        let mut cred_iter = headers.get_all(CREDENTIAL_HEADER).iter();
        let first_cred = cred_iter.next();
        if cred_iter.next().is_some() && asi_hard {
            crate::metrics::record_federation_cred_verify(false);
            const M_CRED_DUP: &str = "sync: duplicate X-Memory-Cred headers refused fail-closed under asi-hard (#10830 STD5-P1-6)";
            tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), "{M_CRED_DUP}");
            return None;
        }
        let Some(cred_value) = first_cred.and_then(|v| v.to_str().ok()) else {
            crate::metrics::record_federation_cred_verify(false);
            if asi_hard {
                const M_CRED_NONUTF8: &str = "sync: non-UTF-8 X-Memory-Cred refused fail-closed under asi-hard (no legacy .pub fallback; #10830 STD5-P1-6)";
                tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), "{M_CRED_NONUTF8}");
                return None;
            }
            return load_disk_peer_key_in_dir(peer_id, key_dir_override);
        };
        let resolved = if cred_value.starts_with(CREDENTIAL_PREFIX_V2) {
            verify_v2_suite_credential_key(cred_value, peer_id, bundle, now_unix, key_dir_override)
        } else {
            let chain_value = headers.get(CHAIN_HEADER).and_then(|v| v.to_str().ok());
            verify_credential_pubkey_outcome(
                cred_value,
                chain_value,
                peer_id,
                bundle,
                now_unix,
                key_dir_override,
            )
        };
        match resolved {
            CredResolveOutcome::Verified(key) => {
                crate::metrics::record_federation_cred_verify(true);
                return Some(key);
            }
            CredResolveOutcome::PqcDowngradeRefused => {
                // H-6: a classical v1 (or classical-subject v2) credential when
                // the anchor issuer or peer has an enrolled ML-DSA-87 key MUST
                // fail closed to None regardless of `asi_hard` — never fall
                // back to a legacy disk key.
                crate::metrics::record_federation_cred_verify(false);
                return None;
            }
            CredResolveOutcome::Failed => {
                crate::metrics::record_federation_cred_verify(false);
                if asi_hard {
                    const M_CRED_FAIL_CLOSED: &str = "sync: presented X-Memory-Cred failed verification under asi-hard; refusing legacy .pub fallback (#10830 STD5-P1-6)";
                    tracing::warn!(target: crate::federation::SIGNING_TRACE_TARGET, peer_id = %peer_id.unwrap_or(""), "{M_CRED_FAIL_CLOSED}");
                    return None;
                }
            }
        }
    }
    load_disk_peer_key_in_dir(peer_id, key_dir_override)
}

/// Posture-parameterized core of `resolve_peer_verifying_key` (`#10830`
/// `STD5-P1-6`): under `asi-hard`, a presented `X-Memory-Cred` that fails
/// verification (`WrongTrustDomain` / `Expired` / `BadSignature` / malformed /
/// subject mismatch) fails closed (`None`) instead of falling back to the
/// legacy `.pub` key.
pub fn resolve_peer_verifying_key_with_posture(
    headers: &HeaderMap,
    peer_id: Option<&str>,
    bundle: &TrustBundle,
    now_unix: i64,
    asi_hard: bool,
) -> Option<VerifyingKey> {
    resolve_peer_key_with_posture(headers, peer_id, bundle, now_unix, asi_hard)
        .and_then(|k| k.ed25519_key())
}

/// v0.7.0 FED-P2d / FED-P4 — verify a wire `X-Memory-Cred` (+ optional
/// `X-Memory-Cred-Chain`) against the trust bundle and bind it to the
/// claimed peer-id.
///
/// Returns the leaf credential's subject verifying key only when ALL hold:
///   - the leaf header value parses as a `SignedCredential`,
///   - any presented intermediate-chain header parses,
///   - the assembled chain verifies against the bundle: the anchor's
///     issuer is trusted, every link's signature + window + name + domain
///     binding holds, and the depth is within `DEFAULT_MAX_CHAIN_DEPTH`
///     (a one-level chain — no chain header — reduces to the exact P2/P3
///     `bundle.verify` semantics),
///   - the leaf's `subject_agent_id` equals the claimed `X-Peer-Id`
///     (identity binding — prevents a valid credential for agent A from
///     authenticating a push attributed to agent B).
///
/// Any failure logs a WARN against `federation::signing` and returns
/// `None`, signalling the caller to fall through to the legacy path.
#[cfg(test)]
fn verify_credential_pubkey(
    cred_value: &str,
    chain_value: Option<&str>,
    peer_id: Option<&str>,
    bundle: &TrustBundle,
    now_unix: i64,
) -> Option<VerifyingKey> {
    match verify_credential_pubkey_outcome(cred_value, chain_value, peer_id, bundle, now_unix, None)
    {
        CredResolveOutcome::Verified(k) => k.ed25519_key(),
        CredResolveOutcome::PqcDowngradeRefused | CredResolveOutcome::Failed => None,
    }
}

fn verify_credential_pubkey_outcome(
    cred_value: &str,
    chain_value: Option<&str>,
    peer_id: Option<&str>,
    bundle: &TrustBundle,
    now_unix: i64,
    key_dir_override: Option<&std::path::Path>,
) -> CredResolveOutcome {
    let leaf = match SignedCredential::from_header_value(cred_value) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                tag = e.tag(),
                peer_id = %peer_id.unwrap_or(""),
                "sync: X-Memory-Cred malformed; falling back to legacy per-peer verify"
            );
            return CredResolveOutcome::Failed;
        }
    };
    let intermediates = match chain_value {
        Some(value) => match CertChain::intermediates_from_header_value(value) {
            Ok(inters) => inters,
            Err(e) => {
                tracing::warn!(
                    target: crate::federation::SIGNING_TRACE_TARGET,
                    tag = e.tag(),
                    peer_id = %peer_id.unwrap_or(""),
                    "sync: X-Memory-Cred-Chain malformed; falling back to legacy"
                );
                return CredResolveOutcome::Failed;
            }
        },
        None => Vec::new(),
    };
    // H-6 — Anti-downgrade guard on the classical v1 `X-Memory-Cred` path:
    // if the chain's anchor issuer has an enrolled ML-DSA-87 key in the
    // TrustBundle OR the peer has an enrolled `.mldsa87.pub` key on disk,
    // refuse classical v1 credentials fail-closed (never accept a stripped v1
    // downgrade and never fall back to legacy disk keys).
    let anchor_issuer_id = intermediates
        .first()
        .unwrap_or(&leaf)
        .credential()
        .issuer_id
        .clone();
    if bundle.issuer_has_mldsa87(&anchor_issuer_id) {
        tracing::warn!(
            target: crate::federation::SIGNING_TRACE_TARGET,
            issuer_id = %anchor_issuer_id,
            peer_id = %peer_id.unwrap_or(""),
            "H-6: classical v1 X-Memory-Cred refused fail-closed because anchor issuer has an enrolled ML-DSA-87 key in TrustBundle"
        );
        return CredResolveOutcome::PqcDowngradeRefused;
    }
    if peer_has_disk_mldsa87(peer_id, key_dir_override) {
        tracing::warn!(
            target: crate::federation::SIGNING_TRACE_TARGET,
            peer_id = %peer_id.unwrap_or(""),
            "H-6: classical v1 X-Memory-Cred refused fail-closed because peer has an enrolled .mldsa87.pub key on disk"
        );
        return CredResolveOutcome::PqcDowngradeRefused;
    }
    let chain = CertChain::new(leaf, intermediates);
    let cred = match chain.verify(bundle, now_unix, DEFAULT_MAX_CHAIN_DEPTH) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                tag = e.tag(),
                peer_id = %peer_id.unwrap_or(""),
                "sync: X-Memory-Cred chain failed trust-bundle verification; falling back to legacy"
            );
            return CredResolveOutcome::Failed;
        }
    };
    if peer_id != Some(cred.subject_agent_id.as_str()) {
        tracing::warn!(
            target: crate::federation::SIGNING_TRACE_TARGET,
            peer_id = %peer_id.unwrap_or(""),
            cred_subject = %cred.subject_agent_id,
            "sync: X-Memory-Cred subject does not match X-Peer-Id; refusing credential binding"
        );
        return CredResolveOutcome::Failed;
    }
    match cred.subject_verifying_key() {
        Ok(vk) => CredResolveOutcome::Verified(ResolvedPeerKey::Ed25519(vk)),
        Err(e) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                tag = e.tag(),
                peer_id = %peer_id.unwrap_or(""),
                "sync: X-Memory-Cred subject key malformed; falling back to legacy"
            );
            CredResolveOutcome::Failed
        }
    }
}

/// v0.7.0 #791 + #10830 (`STD2-NHI-P1-7`) — verify `X-Memory-Sig` against raw
/// `/sync/push` body bytes and return whether the peer was cryptographically
/// authenticated (`GetSignatureOutcome::Verified` vs `Unverified`) so
/// `peer_reputation` only credits violations to authenticated peers.
pub(super) async fn verify_push_signature_or_reject(
    headers: &HeaderMap,
    body_bytes: &[u8],
    peer_id: Option<&str>,
    nonce_authority: &NonceAuthority<'_>,
) -> Result<GetSignatureOutcome, Response> {
    const ROUTE: &str = "sync_push";
    if !fed_signing::require_sig() {
        return Ok(GetSignatureOutcome::Unverified);
    }
    let sig_header = headers
        .get(fed_signing::SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok());
    let nonce_header = headers
        .get(fed_signing::NONCE_HEADER)
        .and_then(|v| v.to_str().ok());
    if let Some(refusal) = nonce::nonce_oversize_refusal(ROUTE, nonce_header, peer_id) {
        return Err(refusal);
    }
    let pubkey = resolve_peer_key(
        headers,
        peer_id,
        cached_trust_bundle().as_ref(),
        chrono::Utc::now().timestamp(),
    );
    verify::verify_push_signature_with_key(
        ROUTE,
        sig_header,
        nonce_header,
        body_bytes,
        peer_id,
        pubkey.as_ref(),
        nonce_authority,
    )
    .await
}

/// Legacy wrapper around [`verify_push_signature_or_reject`] returning
/// `Some(Response)` on refusal (`None` on allow).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn verify_signature_or_reject(
    headers: &HeaderMap,
    body_bytes: &[u8],
    peer_id: Option<&str>,
    nonce_authority: &NonceAuthority<'_>,
) -> Option<Response> {
    verify_push_signature_or_reject(headers, body_bytes, peer_id, nonce_authority)
        .await
        .err()
}

/// v0.7.0 #1031 / #9596 — verify `X-Memory-Sig` against canonical `GET /sync/since`
/// bytes and enforce nonce freshness.
/// See `verify::verify_get_signature_with_key` for the enforcement matrix.
pub(super) async fn verify_get_signature_or_reject(
    method: &str,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    peer_id: Option<&str>,
    nonce_authority: &NonceAuthority<'_>,
) -> Result<GetSignatureOutcome, Response> {
    const ROUTE: &str = "sync_since";
    if !fed_signing::require_sig() {
        return Ok(GetSignatureOutcome::Unverified);
    }
    let sig_header = headers
        .get(fed_signing::SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok());
    let nonce_header = headers
        .get(fed_signing::NONCE_HEADER)
        .and_then(|v| v.to_str().ok());
    if let Some(refusal) = nonce::nonce_oversize_refusal(ROUTE, nonce_header, peer_id) {
        return Err(refusal);
    }
    let pubkey = resolve_peer_key(
        headers,
        peer_id,
        cached_trust_bundle().as_ref(),
        chrono::Utc::now().timestamp(),
    );
    verify::verify_get_signature_with_key(
        ROUTE,
        method,
        path,
        query,
        sig_header,
        nonce_header,
        peer_id,
        pubkey.as_ref(),
        nonce_authority,
    )
    .await
}

#[cfg(test)]
#[allow(unsafe_code)]
mod verify_arm_tests {
    //! cov3 — direct coverage for the `verify_signature_or_reject` /
    //! `verify_get_signature_or_reject` enforcement-matrix arms the HTTP
    //! integration suites do not reach: the `(sig, no-enrolled-key)`
    //! refusal, the `(None, None)` `peer_not_enrolled` #1088 strict arm,
    //! the require-sig-off bypass, and the `canonical_get_bytes` builder.
    //! These functions are `pub(super)` so the test calls them directly
    //! with synthetic headers rather than going through the router.

    use super::{
        GetSignatureOutcome, NonceAuthority, allow_unenrolled_peers_enabled, canonical_get_bytes,
        require_peer_enrollment_enabled, verify_get_signature_or_reject,
        verify_signature_or_reject,
    };
    use crate::federation::signing::{
        ED25519_PREFIX, REQUIRE_NONCE_ENV, REQUIRE_SIG_ENV, SIGNATURE_HEADER,
    };
    use crate::identity::replay::FederationNonceCache;
    use axum::http::{HeaderMap, HeaderValue};
    use base64::Engine as _;

    // #1789 — delegate to the ONE crate-level `fed_env_test_lock` so the
    // strict enrollment tests here serialise against the permissive
    // opt-back guard the `tests` module's `http_sync_*` handler tests use.
    // A second independent lock would not serialise the two test sets,
    // letting a parallel run leak the flipped enrollment env across them.
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::handlers::fed_env_test_lock()
    }

    /// #9140 — the verify gates are async (the shared nonce claim awaits the
    /// store); drive one on a private current-thread runtime so the sync env
    /// lock above is never held across an `.await`.
    fn block_on_test<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
            .block_on(fut)
    }

    /// #9192 — a migrated in-memory handle for the sqlite nonce authority.
    fn authority_db() -> crate::handlers::Db {
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("db::open");
        std::sync::Arc::new(tokio::sync::Mutex::new((
            conn,
            std::path::PathBuf::from(":memory:"),
            crate::config::ResolvedTtl::default(),
            true,
        )))
    }

    fn sig_header_value() -> HeaderValue {
        let b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        HeaderValue::from_str(&format!("{ED25519_PREFIX}{b64}")).unwrap()
    }

    #[test]
    fn canonical_get_bytes_joins_with_newlines() {
        let out = canonical_get_bytes("GET", "/api/v1/sync/since", "limit=10");
        assert_eq!(out, b"GET\n/api/v1/sync/since\nlimit=10");
        // Empty query still emits the trailing newline boundary.
        let out2 = canonical_get_bytes("GET", "/p", "");
        assert_eq!(out2, b"GET\n/p\n");
    }

    #[test]
    fn require_peer_enrollment_env_arms() {
        let _g = env_lock();
        // SAFETY: env mutation under the test-scoped lock.
        // v0.8.0 #1789 — UNSET is now the SECURE DEFAULT (strict), the
        // inverse of the v0.7.0 permissive default.
        unsafe {
            std::env::remove_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT");
        }
        assert!(
            require_peer_enrollment_enabled(),
            "unset → strict (v0.8 secure default #1789)"
        );
        unsafe {
            std::env::set_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", "1");
        }
        assert!(require_peer_enrollment_enabled(), "1 → strict");
        unsafe {
            std::env::set_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", "true");
        }
        assert!(require_peer_enrollment_enabled(), "true → strict");
        unsafe {
            std::env::remove_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT");
        }
    }

    #[test]
    fn require_peer_enrollment_falsy_opt_out() {
        let _g = env_lock();
        // v0.8.0 #1789 — explicit falsy values revert to v0.7.x permissive.
        // SAFETY: env mutation under the test-scoped lock.
        for falsy in ["0", "false", "FALSE", "no", "No", "off", "OFF", " off "] {
            unsafe {
                std::env::set_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", falsy);
            }
            assert!(
                !require_peer_enrollment_enabled(),
                "{falsy:?} → permissive (falsy opt-out)"
            );
        }
        // Truthy + any other non-falsy string keeps the secure default ON.
        for truthy in ["1", "true", "yes", "on", "anything-else"] {
            unsafe {
                std::env::set_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", truthy);
            }
            assert!(
                require_peer_enrollment_enabled(),
                "{truthy:?} → strict (non-falsy)"
            );
        }
        unsafe {
            std::env::remove_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT");
        }
    }

    #[test]
    fn allow_unenrolled_peers_env_arms() {
        let _g = env_lock();
        // v0.8.0 #1789 — companion escape hatch (#44). Default false;
        // truthy 1/true/yes/on enables it.
        // SAFETY: env mutation under the test-scoped lock.
        unsafe {
            std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS");
        }
        assert!(
            !allow_unenrolled_peers_enabled(),
            "unset → escape hatch closed"
        );
        for truthy in ["1", "true", "TRUE", "yes", "Yes", "on", "ON", " on "] {
            unsafe {
                std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", truthy);
            }
            assert!(
                allow_unenrolled_peers_enabled(),
                "{truthy:?} → escape hatch open"
            );
        }
        for non_truthy in ["0", "false", "no", "off", "garbage"] {
            unsafe {
                std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", non_truthy);
            }
            assert!(
                !allow_unenrolled_peers_enabled(),
                "{non_truthy:?} → escape hatch closed"
            );
        }
        unsafe {
            std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS");
        }
    }

    #[test]
    fn push_require_sig_off_bypasses() {
        let _g = env_lock();
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "0");
        }
        let cache = FederationNonceCache::default();
        let db = authority_db();
        let authority = NonceAuthority::sqlite(&cache, &db);
        let out = block_on_test(verify_signature_or_reject(
            &HeaderMap::new(),
            b"{}",
            Some("peer-x"),
            &authority,
        ));
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
        }
        assert!(out.is_none(), "REQUIRE_SIG=0 bypasses every branch");
    }

    #[test]
    fn push_sig_present_no_enrolled_key_refuses() {
        let _g = env_lock();
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "1");
        }
        let mut headers = HeaderMap::new();
        headers.insert(SIGNATURE_HEADER, sig_header_value());
        let cache = FederationNonceCache::default();
        let db = authority_db();
        let authority = NonceAuthority::sqlite(&cache, &db);
        // peer-id has no on-disk key → (Some, None) arm.
        let out = block_on_test(verify_signature_or_reject(
            &headers,
            b"{}",
            Some("no-such-peer"),
            &authority,
        ));
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
        }
        let resp = out.expect("sig-present + no-key MUST refuse");
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn push_none_none_permissive_when_falsy_opt_out() {
        let _g = env_lock();
        // v0.8.0 #1789 — UNSET is now strict, so the permissive arm is
        // reached by an explicit falsy opt-out. (Preserved-intent: this
        // test still pins that the (None,None) arm CAN allow.)
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "1");
            std::env::set_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", "0");
            std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS");
        }
        let cache = FederationNonceCache::default();
        let db = authority_db();
        let authority = NonceAuthority::sqlite(&cache, &db);
        // No sig, no enrolled key, falsy opt-out → allow-with-WARN (None).
        let out = block_on_test(verify_signature_or_reject(
            &HeaderMap::new(),
            b"{}",
            Some("unenrolled"),
            &authority,
        ));
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
            std::env::remove_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT");
        }
        assert!(
            out.is_none(),
            "(None,None) permissive arm must allow under falsy opt-out"
        );
    }

    #[test]
    fn push_none_none_permissive_when_escape_hatch() {
        let _g = env_lock();
        // v0.8.0 #1789 — escape hatch: enrollment required by default but
        // AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1 allows unenrolled peers
        // during a rollout window.
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "1");
            std::env::remove_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT");
            std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", "1");
        }
        let cache = FederationNonceCache::default();
        let db = authority_db();
        let authority = NonceAuthority::sqlite(&cache, &db);
        let out = block_on_test(verify_signature_or_reject(
            &HeaderMap::new(),
            b"{}",
            Some("unenrolled"),
            &authority,
        ));
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
            std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS");
        }
        assert!(
            out.is_none(),
            "(None,None) escape-hatch arm must allow during rollout"
        );
    }

    #[test]
    fn push_none_none_strict_refuses_by_default_1789() {
        let _g = env_lock();
        // v0.8.0 #1789 — UNSET is the secure default; refuses with no
        // opt-out set. The escape hatch is explicitly removed so the
        // strict path is deterministic.
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "1");
            std::env::remove_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT");
            std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS");
        }
        let cache = FederationNonceCache::default();
        let db = authority_db();
        let authority = NonceAuthority::sqlite(&cache, &db);
        let out = block_on_test(verify_signature_or_reject(
            &HeaderMap::new(),
            b"{}",
            Some("unenrolled"),
            &authority,
        ));
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
        }
        let resp = out.expect("#1789 secure default must refuse unenrolled peer");
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn get_require_sig_off_bypasses() {
        let _g = env_lock();
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "0");
        }
        let cache = FederationNonceCache::default();
        let db = authority_db();
        let authority = NonceAuthority::sqlite(&cache, &db);
        let out = block_on_test(verify_get_signature_or_reject(
            "GET",
            "/api/v1/sync/since",
            "limit=10",
            &HeaderMap::new(),
            Some("peer-x"),
            &authority,
        ));
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
        }
        assert_eq!(out.ok(), Some(GetSignatureOutcome::Unverified));
    }

    #[test]
    fn get_sig_present_no_enrolled_key_refuses() {
        let _g = env_lock();
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "1");
            std::env::set_var(REQUIRE_NONCE_ENV, "0");
        }
        let mut headers = HeaderMap::new();
        headers.insert(SIGNATURE_HEADER, sig_header_value());
        let cache = FederationNonceCache::default();
        let db = authority_db();
        let authority = NonceAuthority::sqlite(&cache, &db);
        let out = block_on_test(verify_get_signature_or_reject(
            "GET",
            "/api/v1/sync/since",
            "limit=10",
            &headers,
            Some("no-such-peer"),
            &authority,
        ));
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
            std::env::remove_var(REQUIRE_NONCE_ENV);
        }
        let resp = out.err().expect("get sig-present + no-key MUST refuse");
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn get_none_none_strict_refuses_1088() {
        let _g = env_lock();
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "1");
            std::env::set_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT", "1");
            std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS");
        }
        let cache = FederationNonceCache::default();
        let db = authority_db();
        let authority = NonceAuthority::sqlite(&cache, &db);
        let out = block_on_test(verify_get_signature_or_reject(
            "GET",
            "/api/v1/sync/since",
            "limit=10",
            &HeaderMap::new(),
            Some("unenrolled"),
            &authority,
        ));
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
            std::env::remove_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT");
        }
        let resp = out.err().expect("#1088 strict must refuse on GET path");
        assert_eq!(resp.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn get_none_none_escape_hatch_allows_1789() {
        let _g = env_lock();
        // v0.8.0 #1789 — escape hatch on the GET surface mirrors push.
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "1");
            std::env::remove_var("AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT");
            std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", "1");
        }
        let cache = FederationNonceCache::default();
        let db = authority_db();
        let authority = NonceAuthority::sqlite(&cache, &db);
        let out = block_on_test(verify_get_signature_or_reject(
            "GET",
            "/api/v1/sync/since",
            "limit=10",
            &HeaderMap::new(),
            Some("unenrolled"),
            &authority,
        ));
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
            std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS");
        }
        assert_eq!(
            out.ok(),
            Some(GetSignatureOutcome::Unverified),
            "escape hatch must allow unenrolled peer on GET during rollout, unauthenticated"
        );
    }
}
