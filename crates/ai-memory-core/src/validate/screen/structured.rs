// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::detectors::looks_like_jwt;
use super::{
    ATTESTATION_JWT_CARVE_OUT_KEYS, ATTESTATION_JWT_MAX_HEADER_B64_LEN,
    ATTESTATION_JWT_MAX_PAYLOAD_B64_LEN, KIND_JWT, PEM_BEGIN_MARKER, ResidualRefusal,
    ScreenOutcome, SecretRefusal, SecretScreenMode, metadata_key_is_carved_out, redact_for_storage,
    redact_string_always, redact_string_noting, screen, screen_for_caller,
    screen_metadata_values_for_caller, screen_mode,
};

/// STORAGE-funnel metadata redact (#1844 / #9362): the redact-only sibling of
/// [`screen_metadata_values_for_caller`], sharing the EXACT SAME closed
/// allowlist and flat attestation-leaf rule. Returns a rebuilt value with
/// every credential-bearing string leaf masked when at least one leaf changed,
/// else `None` (clean / `Off`). NEVER refuses — federation-receive / recovery
/// / internal paths must converge.
#[must_use]
pub fn redact_metadata_values(meta: &serde_json::Value) -> Option<serde_json::Value> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    redact_value_leaves(meta, CarveOutMode::AttestationLeaves)
}

/// #3269 / #9362 — the trust disposition the JSON-leaf recursion applies to the
/// closed attestation allowlist ([`metadata_key_is_carved_out`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CarveOutMode {
    /// Closed-allowlist attestation leaf exemption (#9362 / #3299 / Wave-2 B1):
    /// strictly TOP-LEVEL flat STRING leaves under an exact allowlisted key are
    /// preserved ONLY when [`carveout_string_is_attestation_leaf`] holds (a
    /// validated compact JWS on `attestation_b64` with clean decoded JOSE
    /// header + payload and no other secret kinds, or a detector-clean non-PEM
    /// string). Credential-shaped strings, arbitrary `*_b64` caller keys, and
    /// nested OBJECT/ARRAY subtrees under ANY key are NEVER exempted; every
    /// descent into a child value switches to [`Self::ScreenAll`].
    AttestationLeaves,
    /// Coordination receive path (#3269): the allowlist is DISABLED — every
    /// string leaf is screened and every subtree recursed, regardless of key
    /// name. Used on the coordination receive path (signal `body` /
    /// `reference_ids`, checkpoint `condition` / `metadata`, pending action
    /// `payload`), where attestation lives in dedicated columns, and inside
    /// every nested object/array subtree.
    ScreenAll,
}

/// #9362 — mode-independent recursive cleanliness check over a decoded JSON
/// value (JOSE header or JWT payload) so JSON-escaped credentials inside
/// decoded string leaves or keys cannot bypass [`screen`].
#[must_use]
pub(super) fn value_leaves_screen_clean(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => screen(s) == ScreenOutcome::Clean,
        serde_json::Value::Object(map) => map
            .iter()
            .all(|(k, v)| screen(k) == ScreenOutcome::Clean && value_leaves_screen_clean(v)),
        serde_json::Value::Array(arr) => arr.iter().all(value_leaves_screen_clean),
        _ => true,
    }
}

/// #9362 — validates segments 1 and 2 of a compact JWS (`looks_like_jwt`
/// already confirmed 3 base64url segments):
/// - segment 1 (bounded `<= ATTESTATION_JWT_MAX_HEADER_B64_LEN`) base64url-
///   decodes to a UTF-8 JSON object with a non-empty string `"alg"` claim and
///   screens `ScreenOutcome::Clean`;
/// - segment 2 (bounded `<= ATTESTATION_JWT_MAX_PAYLOAD_B64_LEN`) base64url-
///   decodes to a UTF-8 JSON object whose raw decoded text and JSON leaves
///   screen `ScreenOutcome::Clean`.
#[must_use]
pub(super) fn attestation_jwt_segments_valid(token: &str) -> bool {
    use base64::Engine as _;

    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(_sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if header_b64.len() > ATTESTATION_JWT_MAX_HEADER_B64_LEN
        || payload_b64.len() > ATTESTATION_JWT_MAX_PAYLOAD_B64_LEN
    {
        return false;
    }

    let Ok(header_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(header_b64)
    else {
        return false;
    };
    let Ok(header_str) = std::str::from_utf8(&header_bytes) else {
        return false;
    };
    let Ok(header_val) = serde_json::from_str::<serde_json::Value>(header_str) else {
        return false;
    };
    let Some(header_obj) = header_val.as_object() else {
        return false;
    };
    let has_non_empty_alg = header_obj
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|alg| !alg.trim().is_empty());
    if !has_non_empty_alg
        || screen(header_str) != ScreenOutcome::Clean
        || !value_leaves_screen_clean(&header_val)
    {
        return false;
    }

    let Ok(payload_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64)
    else {
        return false;
    };
    let Ok(payload_str) = std::str::from_utf8(&payload_bytes) else {
        return false;
    };
    let Ok(payload_val) = serde_json::from_str::<serde_json::Value>(payload_str) else {
        return false;
    };
    payload_val.is_object()
        && screen(payload_str) == ScreenOutcome::Clean
        && value_leaves_screen_clean(&payload_val)
}

/// #9362 / Wave-2 B1 — a flat STRING leaf under an exact closed-allowlist key
/// is preserved iff it carries no `-----BEGIN` marker AND either:
/// - [`screen`] reports [`ScreenOutcome::Clean`] (e.g. a bare-base64 Ed25519
///   signature/pubkey or clean agent id), OR
/// - `key` is in [`ATTESTATION_JWT_CARVE_OUT_KEYS`] (`"attestation_b64"`), the
///   trimmed value is a strict base64url compact JWS ([`looks_like_jwt`]),
///   every detector hit is solely [`KIND_JWT`], and
///   [`attestation_jwt_segments_valid`] proves segments 1 and 2 decode to clean
///   JSON objects (blocking both segment-1 gluing and base64url secret
///   smuggling).
#[must_use]
pub(super) fn carveout_string_is_attestation_leaf(key: &str, s: &str) -> bool {
    let t = s.trim();
    if t.contains(PEM_BEGIN_MARKER) {
        return false;
    }
    match screen(s) {
        ScreenOutcome::Clean => true,
        ScreenOutcome::Hit { kinds, .. } => {
            ATTESTATION_JWT_CARVE_OUT_KEYS.contains(&key)
                && looks_like_jwt(t)
                && kinds.iter().all(|k| *k == KIND_JWT)
                && attestation_jwt_segments_valid(t)
        }
    }
}

/// Backwards-compatible wrapper for internal unit tests checking the leaf
/// predicate directly under an attestation JWT key (`"attestation_b64"`).
#[cfg(test)]
pub(super) fn receive_carveout_string_is_attestation_leaf(s: &str) -> bool {
    carveout_string_is_attestation_leaf("attestation_b64", s)
}

/// Recursive worker for [`redact_metadata_values`]. Returns `Some(rebuilt)`
/// only when a descendant string leaf was actually redacted, so the clean
/// path keeps the caller's original value (zero rebuild). `mode` selects
/// whether the closed attestation-leaf allowlist is active (see
/// [`CarveOutMode`]).
pub(super) fn redact_value_leaves(
    val: &serde_json::Value,
    mode: CarveOutMode,
) -> Option<serde_json::Value> {
    redact_value_leaves_noting(val, mode, &mut Vec::new())
}

/// [`redact_value_leaves`], noting residual kinds (see
/// [`redact_string_noting`]).
pub(super) fn redact_value_leaves_noting(
    val: &serde_json::Value,
    mode: CarveOutMode,
    residual: &mut Vec<&'static str>,
) -> Option<serde_json::Value> {
    redact_value_leaves_inner(val, mode, residual, false)
}

pub(super) fn redact_value_leaves_inner(
    val: &serde_json::Value,
    mode: CarveOutMode,
    residual: &mut Vec<&'static str>,
    ignore_off_mode: bool,
) -> Option<serde_json::Value> {
    match val {
        serde_json::Value::String(s) => {
            let red = if ignore_off_mode {
                redact_string_always(s, residual)
            } else {
                redact_string_noting(s, residual)
            };
            red.map(serde_json::Value::String)
        }
        serde_json::Value::Object(map) => {
            let mut changed = false;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                // STD2-P1-5 (#10830) — redact JSON object keys `k` as well as
                // values so credentials cannot survive inside key names.
                let red_key = if ignore_off_mode {
                    redact_string_always(k, residual)
                } else {
                    redact_string_noting(k, residual)
                };
                let (out_key, key_redacted) = match red_key {
                    Some(rk) => {
                        changed = true;
                        let mut candidate = rk;
                        if out.contains_key(&candidate)
                            || (candidate != *k && map.contains_key(&candidate))
                        {
                            let base = candidate;
                            let mut suffix: usize = 1;
                            loop {
                                let disambiguated = format!("{base}#{suffix}");
                                if !out.contains_key(&disambiguated)
                                    && !map.contains_key(&disambiguated)
                                {
                                    candidate = disambiguated;
                                    break;
                                }
                                suffix += 1;
                            }
                        }
                        (candidate, true)
                    }
                    None => (k.clone(), false),
                };
                let carved = !key_redacted && metadata_key_is_carved_out(k);
                let preserve = match mode {
                    CarveOutMode::AttestationLeaves
                        if carved
                            && v.as_str()
                                .is_some_and(|s| carveout_string_is_attestation_leaf(k, s)) =>
                    {
                        true
                    }
                    CarveOutMode::AttestationLeaves | CarveOutMode::ScreenAll => false,
                };
                if preserve {
                    out.insert(out_key, v.clone());
                    continue;
                }
                if let Some(red) =
                    redact_value_leaves_inner(v, CarveOutMode::ScreenAll, residual, ignore_off_mode)
                {
                    changed = true;
                    out.insert(out_key, red);
                } else {
                    out.insert(out_key, v.clone());
                }
            }
            changed.then_some(serde_json::Value::Object(out))
        }
        serde_json::Value::Array(arr) => {
            let mut changed = false;
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                if let Some(red) =
                    redact_value_leaves_inner(v, CarveOutMode::ScreenAll, residual, ignore_off_mode)
                {
                    changed = true;
                    out.push(red);
                } else {
                    out.push(v.clone());
                }
            }
            changed.then_some(serde_json::Value::Array(out))
        }
        _ => None,
    }
}

/// #3269 — federation-RECEIVE JSON redact: screens EVERY string leaf with the
/// #1844 name carve-out DISABLED ([`CarveOutMode::ScreenAll`]), so a hostile
/// peer cannot smuggle a credential past the screen under an attacker-chosen
/// `*_b64` / carve-out key name (as a bare string leaf OR a nested object
/// subtree). Returns `Some(rebuilt)` only when a leaf actually changed.
///
/// The caller MUST gate on `screen_mode() == Off` first (the coordination
/// entrypoints [`redact_signal_for_storage`] / [`redact_checkpoint_for_storage`]
/// / [`redact_pending_action_for_storage`] already do), so this helper is only
/// reached under a non-`Off` mode.
#[must_use]
pub(super) fn redact_json_for_receive(val: &serde_json::Value) -> Option<serde_json::Value> {
    redact_value_leaves(val, CarveOutMode::ScreenAll)
}

/// STORAGE-funnel WHOLE-ROW redact (#1844): masks credential material in
/// EVERY cleartext-indexed field the screen historically missed — `content`,
/// `title`, each `tag`, and `metadata` string-leaf values (minus the
/// [`METADATA_SCREEN_CARVE_OUT_KEYS`] carve-out) — rebuilding the row only
/// when something changed. It never refuses by itself; the write funnels of
/// both backends call [`redact_memory_for_storage_checked`], which refuses
/// a row whose redacted copy still screens as a hit (#8855 round 2, ruling
/// (e)). Returns `None` (zero-copy) when the row is clean or screening is
/// `Off`.
#[must_use]
pub fn redact_memory_for_storage(mem: &crate::models::Memory) -> Option<crate::models::Memory> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    redact_memory_with_carveout(mem, CarveOutMode::AttestationLeaves)
}

/// #9555 — unconditional storage redaction independent of the process's
/// active [`screen_mode`]. Used by signed-store verification when a daemon
/// running `off` verifies a payload signed by a stricter (`redact`/`refuse`)
/// process. Returns `None` when the row is clean.
#[must_use]
pub fn redact_memory_for_storage_forced(
    mem: &crate::models::Memory,
) -> Option<crate::models::Memory> {
    redact_memory_noting_inner(mem, CarveOutMode::AttestationLeaves, &mut Vec::new(), true)
}

/// #3299 / Wave-2 B1 / #9362 — federation-RECEIVE memory redact. Shares the
/// same closed-allowlist [`CarveOutMode::AttestationLeaves`] rule as storage
/// redaction: only flat attestation string leaves under the exact closed
/// allowlist survive; arbitrary `*_b64` keys, credential-shaped string leaves,
/// and hostile object/array subtrees are screened. Wire this into receive
/// funnels (`insert_if_newer` / `merge_inbound` / `apply_remote_memory` /
/// `redact_inbound_before_attestation`).
#[must_use]
pub fn redact_memory_for_receive(mem: &crate::models::Memory) -> Option<crate::models::Memory> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    redact_memory_with_carveout(mem, CarveOutMode::AttestationLeaves)
}

/// #8855 round 2 (ruling (e)) — [`redact_memory_for_storage`] for the
/// write funnels: `Err` when any field's redacted copy (content, title, a
/// tag, a metadata leaf) still screens as a hit, so no row is stored from
/// it. `Ok(None)` when the row is clean or screening is `Off`.
///
/// # Errors
/// [`ResidualRefusal`] naming every residual kind.
pub fn redact_memory_for_storage_checked(
    mem: &crate::models::Memory,
) -> Result<Option<crate::models::Memory>, ResidualRefusal> {
    redact_memory_checked(mem, CarveOutMode::AttestationLeaves)
}

/// #8855 round 2 (ruling (e)) — [`redact_memory_for_receive`] for the
/// federation-receive funnels; same refusal as
/// [`redact_memory_for_storage_checked`].
///
/// # Errors
/// [`ResidualRefusal`] naming every residual kind.
pub fn redact_memory_for_receive_checked(
    mem: &crate::models::Memory,
) -> Result<Option<crate::models::Memory>, ResidualRefusal> {
    redact_memory_checked(mem, CarveOutMode::AttestationLeaves)
}

pub(super) fn redact_memory_checked(
    mem: &crate::models::Memory,
    meta_mode: CarveOutMode,
) -> Result<Option<crate::models::Memory>, ResidualRefusal> {
    if screen_mode() == SecretScreenMode::Off {
        return Ok(None);
    }
    let mut residual = Vec::new();
    let screened = redact_memory_noting(mem, meta_mode, &mut residual);
    if residual.is_empty() {
        return Ok(screened);
    }
    residual.sort_unstable();
    residual.dedup();
    Err(ResidualRefusal { kinds: residual })
}

pub(super) fn redact_memory_with_carveout(
    mem: &crate::models::Memory,
    meta_mode: CarveOutMode,
) -> Option<crate::models::Memory> {
    redact_memory_noting(mem, meta_mode, &mut Vec::new())
}

pub(super) fn redact_memory_noting(
    mem: &crate::models::Memory,
    meta_mode: CarveOutMode,
    residual: &mut Vec<&'static str>,
) -> Option<crate::models::Memory> {
    redact_memory_noting_inner(mem, meta_mode, residual, false)
}

pub(super) fn redact_memory_noting_inner(
    mem: &crate::models::Memory,
    meta_mode: CarveOutMode,
    residual: &mut Vec<&'static str>,
    ignore_off_mode: bool,
) -> Option<crate::models::Memory> {
    let redact_str = |s: &str, res: &mut Vec<&'static str>| {
        if ignore_off_mode {
            redact_string_always(s, res)
        } else {
            redact_string_noting(s, res)
        }
    };
    let content = redact_str(&mem.content, residual);
    let title = redact_str(&mem.title, residual);
    let tags: Option<Vec<String>> = {
        let mut changed = false;
        let rebuilt: Vec<String> = mem
            .tags
            .iter()
            .map(|t| {
                redact_str(t, residual).map_or_else(
                    || t.clone(),
                    |red| {
                        changed = true;
                        red
                    },
                )
            })
            .collect();
        changed.then_some(rebuilt)
    };
    let metadata = if !ignore_off_mode && screen_mode() == SecretScreenMode::Off {
        None
    } else {
        redact_value_leaves_inner(&mem.metadata, meta_mode, residual, ignore_off_mode)
    };
    // STD2-P1-5 (#10830) — screen `source_uri` and `citations[].uri` through
    // the storage redaction funnel alongside content/title/tags/metadata.
    let source_uri: Option<Option<String>> = mem
        .source_uri
        .as_deref()
        .and_then(|uri| redact_str(uri, residual))
        .map(Some);
    let citations: Option<Vec<crate::models::Citation>> = {
        let mut changed = false;
        let rebuilt: Vec<crate::models::Citation> = mem
            .citations
            .iter()
            .map(|c| {
                if let Some(red_uri) = redact_str(&c.uri, residual) {
                    changed = true;
                    crate::models::Citation {
                        uri: red_uri,
                        ..c.clone()
                    }
                } else {
                    c.clone()
                }
            })
            .collect();
        changed.then_some(rebuilt)
    };
    // v1.1.0 (#10835) — screen every string field of `Memory::falsifiers`
    // (`condition`, `evidence_kind`, `check_uri`, `source_ref`) through the
    // storage redaction funnel.
    let falsifiers: Option<Vec<crate::models::Falsifier>> = {
        let mut changed = false;
        let rebuilt: Vec<crate::models::Falsifier> = mem
            .falsifiers
            .iter()
            .map(|f| {
                let red_cond = redact_str(&f.condition, residual);
                let red_kind = f
                    .evidence_kind
                    .as_deref()
                    .and_then(|s| redact_str(s, residual));
                let red_uri = f.check_uri.as_deref().and_then(|s| redact_str(s, residual));
                let red_ref = f
                    .source_ref
                    .as_deref()
                    .and_then(|s| redact_str(s, residual));
                if red_cond.is_some()
                    || red_kind.is_some()
                    || red_uri.is_some()
                    || red_ref.is_some()
                {
                    changed = true;
                    crate::models::Falsifier {
                        condition: red_cond.unwrap_or_else(|| f.condition.clone()),
                        evidence_kind: red_kind.or_else(|| f.evidence_kind.clone()),
                        check_uri: red_uri.or_else(|| f.check_uri.clone()),
                        status: f.status,
                        source_ref: red_ref.or_else(|| f.source_ref.clone()),
                    }
                } else {
                    f.clone()
                }
            })
            .collect();
        changed.then_some(rebuilt)
    };

    if content.is_none()
        && title.is_none()
        && tags.is_none()
        && metadata.is_none()
        && source_uri.is_none()
        && citations.is_none()
        && falsifiers.is_none()
    {
        return None;
    }
    // v1.1.0 (#10835) — if redaction mutated the signed falsifiers surface on a
    // row carrying a `write_signature`, strip the now-invalid signature and
    // reset `attest_level` to `claimed` so the row never stores a stale
    // signature over pre-redaction bytes.
    let mut final_metadata = metadata.unwrap_or_else(|| mem.metadata.clone());
    if falsifiers.is_some()
        && let Some(obj) = final_metadata.as_object_mut()
        && obj
            .remove(crate::models::field_names::WRITE_SIGNATURE)
            .is_some()
    {
        obj.insert(
            crate::models::field_names::ATTEST_LEVEL.to_string(),
            serde_json::Value::String("claimed".to_string()),
        );
        obj.insert(
            crate::models::field_names::ATTEST_RESET_REASON.to_string(),
            serde_json::Value::String("falsifier_redacted".to_string()),
        );
    }
    Some(crate::models::Memory {
        content: content.unwrap_or_else(|| mem.content.clone()),
        title: title.unwrap_or_else(|| mem.title.clone()),
        tags: tags.unwrap_or_else(|| mem.tags.clone()),
        metadata: final_metadata,
        source_uri: source_uri.unwrap_or_else(|| mem.source_uri.clone()),
        citations: citations.unwrap_or_else(|| mem.citations.clone()),
        falsifiers: falsifiers.unwrap_or_else(|| mem.falsifiers.clone()),
        ..mem.clone()
    })
}

// ── #2994 — coordination-plane caller screen ─────────────────────────────
//
// The coordination write plane (actions / signals / checkpoints / routines)
// inserts caller content DIRECTLY via the `crate::{actions,signals,
// checkpoints}` free-functions — it never crosses the `db::insert` /
// `insert_if_newer` storage funnel that carries the origin-blind redact
// backstop for the memory lane. So under the certified `refuse` posture a
// pasted credential in an action title / signal body / checkpoint condition
// was persisted verbatim (and a signal EGRESSES over `/sync/push`). These
// two helpers close that leak on the CALLER-origin coordination path with
// the SAME disposition the memory lane uses (`refuse` refuses, `redact`
// stores a masked copy, `off` is byte-identical): `screen_for_caller`
// enforces the refusal, then `redact_for_storage` / `redact_metadata_values`
// apply the mask so the two non-refusing modes still strip the credential
// before the direct insert. Federation-RECEIVE of a coordination row must
// NOT refuse (it would diverge replicas) — that arm calls
// `redact_for_storage` / `redact_metadata_values` directly.

/// CALLER-origin coordination screen for a plain-text field (an action /
/// checkpoint title, a signal subject, a routine name). Refuses under
/// [`SecretScreenMode::Refuse`]; masks the span in place under
/// [`SecretScreenMode::Redact`]; leaves the field byte-identical under
/// [`SecretScreenMode::Off`] (or when no credential is detected).
///
/// # Errors
/// [`SecretRefusal`] when the mode is `Refuse` and a credential is detected.
pub fn screen_text_field_for_caller(field: &mut String) -> Result<(), SecretRefusal> {
    screen_for_caller(field)?;
    if let Some(redacted) = redact_for_storage(field) {
        *field = redacted;
    }
    Ok(())
}

/// CALLER-origin coordination screen for a structured (JSON) field (an
/// action payload, a signal body, a checkpoint condition, a routine
/// template). Screens every string leaf outside the crypto/system carve-out
/// ([`METADATA_SCREEN_CARVE_OUT_KEYS`]) so a legitimate base64 signature /
/// pubkey is never false-refused or mangled. Same three-mode disposition as
/// [`screen_text_field_for_caller`].
///
/// # Errors
/// [`SecretRefusal`] for the first carve-out-eligible string leaf that, under
/// `Refuse` mode, carries a credential.
pub fn screen_json_field_for_caller(field: &mut serde_json::Value) -> Result<(), SecretRefusal> {
    screen_metadata_values_for_caller(field)?;
    if let Some(redacted) = redact_metadata_values(field) {
        *field = redacted;
    }
    Ok(())
}

// ── #3049 — coordination-plane FEDERATION-RECEIVE screen ─────────────────
//
// #2994 (above) closed the CALLER-origin coordination leak. The federation
// RECEIVE arm — `POST /sync/push` `signals[]` / `checkpoints[]` — had ZERO
// screening at v1.0.0 base: neither apply loop in
// `handlers::federation_receive` called any `secret_screen` entry point, so
// a peer running `AI_MEMORY_SECRET_SCREEN_MODE=off` (or a hostile peer)
// could land a credential verbatim in this node's `signals` /
// `checkpoints` tables, where it is queryable on this node. It is NOT
// forensic-exported and is NOT re-egressed on the next `/sync/push`
// (those two claims were overstated; #3297).
//
// Disposition is REDACT-ONLY, never refuse — a refused inbound row would
// diverge replicas (the #1821 lesson, and the same rule the memory lane's
// `redact_memory_for_storage` follows). The screen runs AFTER the lane's
// authorization gates (signature / authorship / namespace-scope), because
// those gates answer "did this peer really send these bytes" and must see
// exactly the bytes the peer signed — screening first would false-accuse a
// legitimately-signed secret-bearing row of forgery and silently drop it.
//
// Because the screen mutates bytes that are INSIDE the signed canonical
// surface, it carries the #2340 discipline: when the redaction touches a
// signed field, the presented attestation can no longer cover any bytes
// this node will persist, so it is DROPPED (loud WARN) and the row lands
// honestly UNSIGNED rather than carrying a signature that silently fails
// against its own stored content.

/// Tracing target for a federation-receive coordination redaction that also
/// had to drop the presented attestation (#3049 / #2340 discipline).
pub(super) const COORD_SCREEN_TRACE_TARGET: &str = "secret.redacted";

/// FEDERATION-RECEIVE screen for an inbound `/sync/push` signal (#3049).
///
/// Screens the two caller-controlled credential vectors the #2994 caller arm
/// screens — [`crate::models::Signal::subject`] (plain text) and
/// [`crate::models::Signal::body`] (JSON string leaves, minus the
/// [`METADATA_SCREEN_CARVE_OUT_KEYS`] crypto carve-out) — and returns the
/// row to persist. NEVER refuses. Returns `None` (zero-copy) when the signal
/// is clean or screening is `Off`.
///
/// `subject` and `sha256(body)` are both inside
/// [`crate::identity::sign::SignableSignal`], so a redaction of EITHER
/// invalidates the wire signature: the returned clone then has `signature` and
/// `sender_pubkey` CLEARED (#2340 discipline — an honestly-unsigned row beats
/// one whose signature cannot cover its own stored bytes).
///
/// `reference_ids` (#3278) is an arbitrary peer-controlled JSON value that is
/// **not** a [`crate::identity::sign::SignableSignal`] field, so it is screened
/// too and a hit there is FREE — it never touches the signed surface, so the
/// attestation is preserved when only `reference_ids` changes. `body` /
/// `reference_ids` are screened with the name carve-out DISABLED
/// ([`redact_json_for_receive`]) — a signal's attestation is in
/// `signature`/`sender_pubkey`, never inside this JSON, so the #1844 carve-out
/// protects nothing here and would only reopen the #3269 renamed-key bypass.
#[must_use]
pub fn redact_signal_for_storage(sig: &crate::models::Signal) -> Option<crate::models::Signal> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    fold_screened_signal(
        sig,
        redact_for_storage(&sig.subject),
        redact_json_for_receive(&sig.body),
        redact_json_for_receive(&sig.reference_ids),
    )
}

/// Pure core of [`redact_signal_for_storage`] — split out so the
/// attestation-drop disposition is unit-testable without touching the
/// process-global screen-mode `OnceLock` (the `apply_screened_inbound`
/// precedent).
pub(super) fn fold_screened_signal(
    sig: &crate::models::Signal,
    subject: Option<String>,
    body: Option<serde_json::Value>,
    reference_ids: Option<serde_json::Value>,
) -> Option<crate::models::Signal> {
    if subject.is_none() && body.is_none() && reference_ids.is_none() {
        return None;
    }
    // `#10830` (`S3-P2-2`) — `SignableSignalV2` commits `subject`, `body`, AND
    // `reference_ids` (`reference_ids_sha256`), so redacting any of them
    // mutates the signed surface and must clear the presented attestation.
    let signed_surface_mutated = subject.is_some() || body.is_some() || reference_ids.is_some();
    let mut out = sig.clone();
    if let Some(subject) = subject {
        out.subject = subject;
    }
    if let Some(body) = body {
        out.body = body;
    }
    if let Some(reference_ids) = reference_ids {
        out.reference_ids = reference_ids;
    }
    // A redaction of a SIGNED signal field invalidates the presented signature.
    if signed_surface_mutated && (!out.signature.is_empty() || !out.sender_pubkey.is_empty()) {
        tracing::warn!(
            target: COORD_SCREEN_TRACE_TARGET,
            signal_id = %sig.id,
            "sync_push: secret screen redacted the SIGNED surface of an inbound \
             signal; dropping the presented signature (it covers raw bytes this \
             node will not persist) so the row cannot read as tampered (#3049 / \
             #2340). Origin should redact-before-sign (#1801)."
        );
        out.signature.clear();
        out.sender_pubkey.clear();
    }
    Some(out)
}

/// FEDERATION-RECEIVE screen for an inbound `/sync/push` resolved checkpoint
/// (#3049).
///
/// Screens every free-text / structured field
/// [`crate::checkpoints::apply_inbound_resolution`] can persist from the
/// wire: `title`, `condition`, `resolution`, `resolution_note`, and
/// `metadata`. That is a SUPERSET of the #2994 caller arm (`title` /
/// `condition` / `metadata`) because the resolution CAS additionally
/// persists the wire `resolution` + `resolution_note` onto a locally-pending
/// anchor. NEVER refuses. Returns `None` (zero-copy) when the checkpoint is
/// clean or screening is `Off`.
///
/// Only `resolution` is inside
/// [`crate::identity::sign::SignableCheckpointResolution`]; when THAT field
/// is redacted the presented resolution attestation (`signature` /
/// `resolver_pubkey`) is CLEARED for the same #2340 reason as
/// [`redact_signal_for_storage`]. A hit confined to the unsigned fields
/// keeps the attestation intact — it still covers exactly the bytes it
/// signed.
#[must_use]
pub fn redact_checkpoint_for_storage(
    cp: &crate::models::Checkpoint,
) -> Option<crate::models::Checkpoint> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    fold_screened_checkpoint(
        cp,
        redact_for_storage(&cp.title),
        // #3269 — `condition` / `metadata` are unsigned peer-controlled JSON
        // (only `resolution` is inside `SignableCheckpointResolution`), so they
        // are screened with the name carve-out DISABLED to close the renamed-key
        // bypass. No attestation lives in this JSON, so nothing is mangled.
        redact_json_for_receive(&cp.condition),
        cp.resolution.as_deref().and_then(redact_for_storage),
        cp.resolution_note.as_deref().and_then(redact_for_storage),
        redact_json_for_receive(&cp.metadata),
    )
}

/// Pure core of [`redact_checkpoint_for_storage`] (see
/// [`fold_screened_signal`] for why the fold is split out).
pub(super) fn fold_screened_checkpoint(
    cp: &crate::models::Checkpoint,
    title: Option<String>,
    condition: Option<serde_json::Value>,
    resolution: Option<String>,
    resolution_note: Option<String>,
    metadata: Option<serde_json::Value>,
) -> Option<crate::models::Checkpoint> {
    if title.is_none()
        && condition.is_none()
        && resolution.is_none()
        && resolution_note.is_none()
        && metadata.is_none()
    {
        return None;
    }
    // `#10830` (`S3-P2-2`) — `SignableCheckpointResolutionV2` commits
    // `condition` (`condition_sha256`), `resolution`, AND `resolution_note`,
    // so redacting any of those fields must clear the presented attestation.
    let signed_surface_mutated =
        condition.is_some() || resolution.is_some() || resolution_note.is_some();
    let mut out = cp.clone();
    if let Some(title) = title {
        out.title = title;
    }
    if let Some(condition) = condition {
        out.condition = condition;
    }
    if let Some(resolution) = resolution {
        out.resolution = Some(resolution);
    }
    if let Some(note) = resolution_note {
        out.resolution_note = Some(note);
    }
    if let Some(metadata) = metadata {
        out.metadata = metadata;
    }
    if signed_surface_mutated && (!out.signature.is_empty() || !out.resolver_pubkey.is_empty()) {
        tracing::warn!(
            target: COORD_SCREEN_TRACE_TARGET,
            checkpoint_id = %cp.id,
            "sync_push: secret screen redacted the SIGNED `resolution` of an inbound \
             checkpoint; dropping the presented resolution attestation (it covers raw \
             bytes this node will not persist) so the row cannot read as tampered \
             (#3049 / #2340). Origin should redact-before-sign (#1801)."
        );
        out.signature.clear();
        out.resolver_pubkey.clear();
    }
    Some(out)
}

/// FEDERATION-RECEIVE screen for an inbound `/sync/push` pending action
/// (#3278).
///
/// The `pendings[]` lane persists the arbitrary peer-controlled `payload` JSON
/// (an approve-later governance request) via [`crate::db::upsert_pending_action`]
/// — surfaced by the approvals API and the K10 SSE stream, and whose executor
/// sink is, by the lane's own comment, "strictly more destructive than
/// `memories[]`" — with NO secret screen before this. Screens every `payload`
/// string leaf with the name carve-out DISABLED ([`redact_json_for_receive`]):
/// a [`crate::models::PendingAction`] carries NO signed canonical bytes, so
/// there is no attestation to drop and the redaction is FREE. NEVER refuses (a
/// refused inbound row would diverge replicas — the #1821 lesson the sibling
/// coordination helpers follow). Returns `None` (zero-copy) when the payload is
/// clean or screening is `Off`.
///
/// Screen the row AFTER the lane's authorship / namespace-scope gates
/// ([`crate::handlers::federation_receive::pending_author_authorized`] and the
/// namespace confinement) so those still read the exact bytes the peer sent —
/// credential-shaped agent-ids / namespaces are not detector matches, so the
/// screen leaves the gate-relevant keys intact regardless.
#[must_use]
pub fn redact_pending_action_for_storage(
    pa: &crate::models::PendingAction,
) -> Option<crate::models::PendingAction> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    let payload = redact_json_for_receive(&pa.payload)?;
    tracing::warn!(
        target: COORD_SCREEN_TRACE_TARGET,
        pending_id = %pa.id,
        "sync_push: secret screen redacted credential material from an inbound pending \
         action payload (#3278) before upsert"
    );
    let mut out = pa.clone();
    out.payload = payload;
    Some(out)
}
