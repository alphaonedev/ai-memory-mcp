// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core unit tests for timestamps, signed-write preparation, and attestation stamping.

use super::*;
use crate::identity::keypair;
use crate::identity::sign;
use crate::identity::sign::SignableWrite;
use crate::models::{MemoryKind, Tier};

#[test]
fn stamp_claimed_if_absent_fills_only_when_unset_3018() {
    // Unset → filled with claimed.
    let mut empty = serde_json::json!({});
    stamp_claimed_if_absent(&mut empty);
    assert_eq!(empty["attest_level"].as_str(), Some("claimed"));

    // Already claimed → left claimed (idempotent, no double work).
    let mut claimed = serde_json::json!({ "attest_level": "claimed" });
    stamp_claimed_if_absent(&mut claimed);
    assert_eq!(claimed["attest_level"].as_str(), Some("claimed"));

    // Already agent_attested → NEVER downgraded to claimed.
    let mut attested = serde_json::json!({ "attest_level": "agent_attested" });
    stamp_claimed_if_absent(&mut attested);
    assert_eq!(
        attested["attest_level"].as_str(),
        Some("agent_attested"),
        "insert-if-absent must never downgrade agent_attested -> claimed"
    );

    // Non-object metadata is left untouched (never panics).
    let mut arr = serde_json::json!([1, 2, 3]);
    stamp_claimed_if_absent(&mut arr);
    assert!(arr.is_array());
}

// ---- #3422: cross-backend `created_at` byte-stability -------------------

/// #3422 — the canonical form is EXACTLY what the postgres readback emits:
/// `+00:00` offset, `AutoSi` fractional digits, microsecond precision.
/// Every non-canonical rendering of the same instant maps onto it.
#[test]
fn canonicalize_attested_created_at_maps_every_rendering_onto_one_form_3422() {
    for raw in [
        // `Z` (zulu) suffix — the shape the HTTP sweep caught.
        "2026-09-01T12:00:00Z",
        // Non-UTC offset: the same instant, a different local rendering.
        "2026-09-01T14:00:00+02:00",
        // Already canonical.
        "2026-09-01T12:00:00+00:00",
    ] {
        assert_eq!(
            canonicalize_attested_created_at(raw).as_deref(),
            Some("2026-09-01T12:00:00+00:00"),
            "{raw} must canonicalize onto the postgres readback form"
        );
    }
    // Sub-microsecond digits cannot survive `TIMESTAMPTZ`; they truncate.
    assert_eq!(
        canonicalize_attested_created_at("2026-09-01T12:00:00.123456789Z").as_deref(),
        Some("2026-09-01T12:00:00.123456+00:00")
    );
    // `AutoSi` renders the shortest exact width (0/3/6 digits).
    assert_eq!(
        canonicalize_attested_created_at("2026-09-01T12:00:00.000Z").as_deref(),
        Some("2026-09-01T12:00:00+00:00")
    );
    assert_eq!(
        canonicalize_attested_created_at("2026-09-01T12:00:00.100000Z").as_deref(),
        Some("2026-09-01T12:00:00.100+00:00")
    );
    // Unparseable → None (postgres would reject it at the bind anyway).
    assert!(canonicalize_attested_created_at("2026-09-01 noon").is_none());
    assert!(canonicalize_attested_created_at("").is_none());
}

/// #3422 — canonicalization is IDEMPOTENT, which is what makes
/// `created_at_is_storage_stable` a fixpoint test rather than a
/// hand-enumerated pattern list.
#[test]
fn canonicalize_attested_created_at_is_idempotent_3422() {
    for raw in [
        "2026-09-01T12:00:00Z",
        "2026-09-01T14:00:00+02:00",
        "2026-09-01T12:00:00.123456789Z",
        "2026-09-01T12:00:00.000Z",
        "1999-12-31T23:59:59.999999Z",
    ] {
        let once = canonicalize_attested_created_at(raw).expect("parses");
        let twice = canonicalize_attested_created_at(&once).expect("re-parses");
        assert_eq!(once, twice, "canonicalization must be a fixpoint for {raw}");
        assert!(
            created_at_is_storage_stable(&once),
            "the canonical form must itself be storage-stable"
        );
    }
}

/// #3422 — `now_attestable_rfc3339` is storage-stable by construction, so
/// every row minted with it is signable on BOTH backends. (The bare
/// `chrono::Utc::now().to_rfc3339()` it replaces is NOT: on Linux it
/// renders nanoseconds, which postgres `TIMESTAMPTZ` silently drops.)
#[test]
fn now_attestable_rfc3339_is_storage_stable_3422() {
    let now = now_attestable_rfc3339();
    assert!(
        created_at_is_storage_stable(&now),
        "minted `now` must round-trip both backends: {now}"
    );
    assert!(now.ends_with("+00:00"), "canonical offset rendering: {now}");
}

/// #3422 DENIED path — a caller-signed `created_at` that postgres cannot
/// return byte-for-byte is refused at the funnel, and the refusal names the
/// canonical string to sign (never echoing the caller's raw bytes back).
#[test]
fn prepare_signed_store_refuses_non_storage_stable_created_at_3422() {
    use base64::Engine as _;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 64]);
    // A `Z`-suffixed stamp inside the freshness window.
    let z_form = crate::identity::attest::now_attestable_rfc3339().replace("+00:00", "Z");
    let err = prepare_signed_store(&sig_b64, Some(&z_form))
        .expect_err("a non-round-trippable created_at must be refused");
    assert!(
        err.contains("canonical UTC form"),
        "the refusal must state the contract; got: {err}"
    );
    assert!(
        err.contains("+00:00") && !err.contains(&z_form),
        "the refusal must name the canonical form and NOT reflect the raw input; got: {err}"
    );
    // Nanosecond precision is equally refused (chrono's own default
    // `Utc::now().to_rfc3339()` rendering).
    let nanos = "2026-09-01T12:00:00.123456789+00:00";
    let err = prepare_signed_store(&sig_b64, Some(nanos));
    assert!(
        err.is_err(),
        "nanosecond precision cannot survive TIMESTAMPTZ and must be refused"
    );
}

/// #3422 ALLOWED path — the canonical form is accepted verbatim and adopted
/// unchanged, so the persisted row and the signed envelope stay byte-equal.
#[test]
fn prepare_signed_store_accepts_the_canonical_created_at_3422() {
    use base64::Engine as _;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 64]);
    let canonical = now_attestable_rfc3339();
    let (_sig, adopted) =
        prepare_signed_store(&sig_b64, Some(&canonical)).expect("canonical form is accepted");
    assert_eq!(
        adopted, canonical,
        "the canonical timestamp must be adopted verbatim"
    );
}

/// #3422 DENIED path (signer half) — the daemon REFUSES to mint a signature
/// over a `created_at` it could not re-derive from a postgres row. A
/// signature that reads FORGED at every receiver is strictly worse than no
/// signature: the receive path drops the row instead of landing it
/// `claimed`.
#[test]
fn sign_memory_write_refuses_non_storage_stable_created_at_3422() {
    let kp = keypair::generate("ai:carol").expect("generate");
    let mut mem = make_memory("scale the deployment to three replicas");
    mem.created_at = "2026-09-01T12:00:00.123456789+00:00".to_string();
    let err = sign_memory_write(&kp, &mem, "ai:carol")
        .expect_err("a nanosecond created_at must not be signed");
    assert!(
        format!("{err:#}").contains("#3422"),
        "the refusal must cite the control; got: {err:#}"
    );
    // ALLOWED: the canonical rendering of the same instant signs, and the
    // signature re-derives from the (unchanged) row.
    mem.created_at = "2026-09-01T12:00:00.123456+00:00".to_string();
    let sig = sign_memory_write(&kp, &mem, "ai:carol").expect("canonical created_at signs");
    let level = resolve_write_attest_level(
        &mem,
        "ai:carol",
        Some(&kp.public_base64()),
        Some(&sig),
        true,
    )
    .expect("the minted signature must re-derive from the row");
    assert_eq!(level, crate::identity::verify::AttestLevel::AgentAttested);
}

/// #3422 — THE BUG, reproduced at the unit level without a database: the
/// postgres readback of `created_at` is `TIMESTAMPTZ → to_rfc3339()`. Feed a
/// `Z`-attested row through that transformation and the signature no longer
/// re-derives; feed the canonical form through it and the row is unchanged,
/// so the signature still verifies. This is exactly what
/// `federation_receive::apply_inbound_write_attestation` does to a relayed
/// row on a postgres node.
#[test]
fn postgres_readback_breaks_a_z_attested_row_but_not_a_canonical_one_3422() {
    /// The postgres readback, verbatim: `TIMESTAMPTZ` keeps microseconds
    /// and `store/postgres.rs` renders `DateTime<Utc>::to_rfc3339()`.
    fn postgres_round_trip(created_at: &str) -> String {
        let dt = chrono::DateTime::parse_from_rfc3339(created_at).expect("pg parses");
        crate::models::sal_pure::truncate_to_microseconds(dt.with_timezone(&chrono::Utc))
            .to_rfc3339()
    }

    let kp = keypair::generate("ai:carol").expect("generate");
    let mut mem = make_memory("scale the deployment to three replicas");

    // (a) The `Z` form the HTTP sweep attested with. Signing it directly
    //     bypasses the new guard the way pre-#3422 code did.
    mem.created_at = "2026-09-01T12:00:00Z".to_string();
    let content_hash = content_sha256(&mem.content);
    let legacy_sig = sign::sign_write(
        &kp,
        &SignableWrite {
            agent_id: "ai:carol",
            namespace: &mem.namespace,
            title: &mem.title,
            kind: mem.memory_kind.as_str(),
            created_at: &mem.created_at,
            content_sha256: &content_hash,
        },
    )
    .expect("sign");
    // Verifies against the row as authored…
    assert!(
        resolve_write_attest_level(
            &mem,
            "ai:carol",
            Some(&kp.public_base64()),
            Some(&legacy_sig),
            true
        )
        .is_ok(),
        "the signature verifies before the storage hop"
    );
    // …and is unverifiable the moment postgres has returned the row.
    let mut from_pg = mem.clone();
    from_pg.created_at = postgres_round_trip(&mem.created_at);
    assert_ne!(from_pg.created_at, mem.created_at, "pg re-renders `…Z`");
    assert!(
        resolve_write_attest_level(
            &from_pg,
            "ai:carol",
            Some(&kp.public_base64()),
            Some(&legacy_sig),
            true
        )
        .is_err(),
        "#3422: the pg readback must break re-derivation of a `…Z` attested row"
    );

    // (b) The canonical form the funnel now enforces survives the hop.
    mem.created_at = "2026-09-01T12:00:00+00:00".to_string();
    let sig = sign_memory_write(&kp, &mem, "ai:carol").expect("canonical signs");
    let mut from_pg = mem.clone();
    from_pg.created_at = postgres_round_trip(&mem.created_at);
    assert_eq!(
        from_pg.created_at, mem.created_at,
        "the canonical form is a postgres fixpoint"
    );
    assert!(
        resolve_write_attest_level(
            &from_pg,
            "ai:carol",
            Some(&kp.public_base64()),
            Some(&sig),
            true
        )
        .is_ok(),
        "#3422: the canonical form must re-derive after the storage hop"
    );
}

fn make_memory(content: &str) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "team/alpha".to_string(),
        title: "kubernetes deployment guide".to_string(),
        content: content.to_string(),
        tags: Vec::new(),
        priority: 5,
        confidence: 1.0,
        source: "cli".to_string(),
        access_count: 0,
        created_at: "2026-06-01T12:00:00+00:00".to_string(),
        updated_at: "2026-06-01T12:00:00+00:00".to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
    }
}

/// Build a SignableWrite matching `make_memory`'s fields so a test can
/// produce a valid signature over the exact bytes the gate re-derives.
fn sign_for(kp: &keypair::AgentKeypair, mem: &Memory, agent_id: &str) -> Vec<u8> {
    let hash = content_sha256(&mem.content);
    let write = SignableWrite {
        agent_id,
        namespace: &mem.namespace,
        title: &mem.title,
        kind: mem.memory_kind.as_str(),
        created_at: &mem.created_at,
        content_sha256: &hash,
    };
    sign::sign_write(kp, &write).unwrap()
}

#[test]
fn content_sha256_is_deterministic_and_bound() {
    let a = content_sha256("hello");
    let b = content_sha256("hello");
    let c = content_sha256("world");
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_eq!(a.len(), 32);
}

#[test]
fn unsigned_write_permissive_stamps_claimed() {
    let mut mem = make_memory("first content");
    let level = stamp_attestation(&mut mem, "ai:curator", None, None, false).unwrap();
    assert_eq!(level, AttestLevel::Claimed);
    assert_eq!(
        mem.metadata.get("attest_level").and_then(|v| v.as_str()),
        Some("claimed")
    );
}

#[test]
fn unsigned_write_required_is_rejected_and_not_stamped() {
    let mut mem = make_memory("first content");
    let kp = keypair::generate("ai:curator").unwrap();
    let pk = kp.public_base64();
    let err = stamp_attestation(&mut mem, "ai:curator", Some(&pk), None, true).unwrap_err();
    assert!(err.to_string().contains("attestation"), "got: {err}");
    // Rejected writes must NOT carry a stamp.
    assert!(mem.metadata.get("attest_level").is_none());
}

#[test]
fn signed_write_with_bound_key_stamps_agent_attested() {
    let kp = keypair::generate("ai:curator").unwrap();
    let mem_for_sig = make_memory("first content");
    let sig = sign_for(&kp, &mem_for_sig, "ai:curator");
    let pk = kp.public_base64();

    let mut mem = make_memory("first content");
    let level = stamp_attestation(&mut mem, "ai:curator", Some(&pk), Some(&sig), false).unwrap();
    assert_eq!(level, AttestLevel::AgentAttested);
    assert_eq!(
        mem.metadata.get("attest_level").and_then(|v| v.as_str()),
        Some("agent_attested")
    );
}

#[test]
fn forged_signature_is_rejected_even_when_permissive() {
    let kp = keypair::generate("ai:curator").unwrap();
    let other = keypair::generate("ai:other").unwrap();
    let mem_for_sig = make_memory("first content");
    // Sign with `other`, present `kp`'s key as bound → forged.
    let sig = sign_for(&other, &mem_for_sig, "ai:curator");
    let pk = kp.public_base64();

    let mut mem = make_memory("first content");
    let err = stamp_attestation(&mut mem, "ai:curator", Some(&pk), Some(&sig), false).unwrap_err();
    assert!(err.to_string().contains("attestation failed"), "got: {err}");
    assert!(mem.metadata.get("attest_level").is_none());
}

#[test]
fn tampered_content_breaks_attestation() {
    let kp = keypair::generate("ai:curator").unwrap();
    // Sign over "first content"…
    let mem_for_sig = make_memory("first content");
    let sig = sign_for(&kp, &mem_for_sig, "ai:curator");
    let pk = kp.public_base64();
    // …but persist a memory whose content was swapped.
    let mut mem = make_memory("TAMPERED content");
    let err = stamp_attestation(&mut mem, "ai:curator", Some(&pk), Some(&sig), false).unwrap_err();
    assert!(err.to_string().contains("attestation failed"), "got: {err}");
}

/// #1985 — the I/O-free parse core behind
/// `require_agent_attestation_for`, over the tri-state × surface matrix.
/// No process-env mutation here (the parallel lib-test binary must never
/// set the require flag — see `src/mcp/tools/store/tests.rs` §#626); the
/// env-backed reader is covered by the env-serialised
/// `tests/config_precedence.rs`.
#[test]
fn require_flag_parse_core_surface_scoped_default() {
    use WriteSurface::{Cli, HttpDirect, Mcp};

    // ---- Explicit opt-OUT spellings → permissive on EVERY surface. ----
    for v in ["0", "false", "FALSE", "False"] {
        for surface in [HttpDirect, Mcp, Cli] {
            assert!(
                !resolve_require_agent_attestation(Some(v), surface),
                "{v} must read as the global permissive opt-out on {surface:?}"
            );
        }
    }

    // ---- Explicit opt-IN spellings → required on EVERY surface. ----
    for v in ["1", "true", "TRUE", "True"] {
        for surface in [HttpDirect, Mcp, Cli] {
            assert!(
                resolve_require_agent_attestation(Some(v), surface),
                "{v} must read as global strict on {surface:?}"
            );
        }
    }

    // ---- Unset / unrecognized → surface-scoped compiled default:
    // HttpDirect fails CLOSED, MCP/CLI operator-as-actor stay permissive.
    for value in [None, Some("no"), Some(""), Some("yes-please"), Some("2")] {
        assert!(
            resolve_require_agent_attestation(value, HttpDirect),
            "{value:?} must require attestation on the HTTP-direct surface (fail-closed)"
        );
        assert!(
            !resolve_require_agent_attestation(value, Mcp),
            "{value:?} must stay permissive on the MCP surface (operator-as-actor)"
        );
        assert!(
            !resolve_require_agent_attestation(value, Cli),
            "{value:?} must stay permissive on the CLI surface (operator-as-actor)"
        );
    }
}

#[test]
fn prepare_signed_store_accepts_fresh_envelope() {
    use base64::Engine as _;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 64]);
    // #3422 — the freshness window accepts only the canonical
    // storage-stable rendering; `Utc::now().to_rfc3339()` renders
    // nanoseconds, which no postgres `TIMESTAMPTZ` round-trip preserves.
    let created_at = now_attestable_rfc3339();
    let (bytes, ts) = prepare_signed_store(&sig_b64, Some(&created_at)).expect("fresh envelope ok");
    assert_eq!(bytes, vec![7u8; 64]);
    assert_eq!(ts, created_at.trim());
}

#[test]
fn prepare_signed_store_rejects_bad_base64() {
    let err = prepare_signed_store("not base64!!!", Some("2026-06-01T12:00:00+00:00"))
        .expect_err("malformed base64 must error");
    assert!(err.contains("base64"), "got: {err}");
}

#[test]
fn prepare_signed_store_requires_created_at() {
    use base64::Engine as _;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    let err = prepare_signed_store(&sig_b64, None).expect_err("missing created_at must error");
    assert!(err.contains("created_at"), "got: {err}");
}

#[test]
fn prepare_signed_store_rejects_non_rfc3339_created_at() {
    use base64::Engine as _;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    let err = prepare_signed_store(&sig_b64, Some("2026-06-01 noon"))
        .expect_err("non-RFC3339 created_at must error");
    assert!(err.contains("RFC3339"), "got: {err}");
}

#[test]
fn prepare_signed_store_rejects_stale_and_postdated_created_at() {
    use base64::Engine as _;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    let stale = (chrono::Utc::now() - chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS + 60))
        .to_rfc3339();
    let future = (chrono::Utc::now() + chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS + 60))
        .to_rfc3339();
    for ts in [stale, future] {
        let err = prepare_signed_store(&sig_b64, Some(&ts))
            .expect_err("out-of-window created_at must error");
        assert!(err.contains("freshness window"), "got: {err}");
    }
}

#[test]
fn prepare_signed_store_enforces_exact_inclusive_skew_boundary() {
    use base64::Engine as _;
    let sig = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    let now = chrono::DateTime::parse_from_rfc3339("2026-09-04T10:00:00.000000+00:00")
        .expect("fixed now")
        .with_timezone(&chrono::Utc);
    for delta in [
        chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS),
        -chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS),
    ] {
        let timestamp = canonical_created_at_stamp(now + delta);
        prepare_signed_store_at(&sig, Some(&timestamp), now)
            .expect("the exact inclusive 300-second endpoint is admitted");
    }
    for delta in [
        chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS) + chrono::Duration::microseconds(1),
        -chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS) - chrono::Duration::microseconds(1),
    ] {
        let timestamp = canonical_created_at_stamp(now + delta);
        let error = prepare_signed_store_at(&sig, Some(&timestamp), now)
            .expect_err("300 seconds plus one microsecond is outside the window");
        assert!(error.contains("freshness window"), "got: {error}");
    }
}

// ── #1801→#1954 sender-EMIT helper unit tests ────────────────────────────

/// The store-time EMIT persists the detached signature under the canonical
/// `write_signature` key as STANDARD base64 — the exact encoding the
/// receiver decodes — and it round-trips back to the signed bytes.
#[test]
fn persist_write_signature_encodes_standard_base64_1801() {
    use base64::Engine as _;
    let kp = keypair::generate("ai:curator").unwrap();
    let mem = make_memory("scale the deployment");
    let sig = sign_memory_write(&kp, &mem, "ai:curator").unwrap();
    let mut m = mem.clone();
    persist_write_signature(&mut m, &sig);
    let stored = m.metadata[crate::models::field_names::WRITE_SIGNATURE]
        .as_str()
        .expect("write_signature is a string leaf");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(stored)
        .expect("standard base64");
    assert_eq!(decoded, sig, "persisted signature must round-trip");
}

/// EMIT is non-clobbering: an already-present signature (a propagated
/// origin signature on a relayed row) is never overwritten (item 3).
#[test]
fn persist_write_signature_never_clobbers_existing_1801() {
    let kp = keypair::generate("ai:curator").unwrap();
    let mem = make_memory("scale the deployment");
    let origin = sign_memory_write(&kp, &mem, "ai:curator").unwrap();
    let mut m = mem.clone();
    persist_write_signature(&mut m, &origin);
    let first = m.metadata[crate::models::field_names::WRITE_SIGNATURE].clone();
    persist_write_signature(&mut m, b"different-bytes-must-be-ignored");
    assert_eq!(
        m.metadata[crate::models::field_names::WRITE_SIGNATURE],
        first,
        "existing signature must be preserved verbatim"
    );
}

/// `redact_before_sign` is a no-op (zero-copy) on clean content, so the
/// signature commits to the unchanged bytes in the common case.
#[test]
fn redact_before_sign_is_noop_on_clean_content_1801() {
    let mem = make_memory("perfectly clean content, no secrets here");
    let mut m = mem.clone();
    redact_before_sign(&mut m);
    assert_eq!(m.content, mem.content, "clean content is left untouched");
    assert_eq!(m.title, mem.title);
}

#[test]
fn s3_p0_3_sign_memory_write_covers_all_security_attributes() {
    let kp = keypair::generate("ai:alice").unwrap();
    let mut base = make_memory("critical production decision");
    base.metadata = serde_json::json!({"scope": "private", "policy": "strict"});
    base.tags = vec!["prod".to_string()];
    base.expires_at = Some("2026-12-31T00:00:00+00:00".to_string());
    base.source_uri = Some("https://internal.example/doc/1".to_string());
    base.valid_from = Some("2026-06-01T00:00:00+00:00".to_string());
    base.valid_until = Some("2026-12-01T00:00:00+00:00".to_string());
    let sig = sign_memory_write(&kp, &base, "ai:alice").unwrap();
    let pk = kp.public_base64();

    // Unmodified memory verifies cleanly.
    assert_eq!(
        resolve_write_attest_level(&base, "ai:alice", Some(&pk), Some(&sig), true).unwrap(),
        AttestLevel::AgentAttested
    );

    // Mutating ANY of the 11 security-critical attributes MUST fail verification.
    let mutations: [(&str, Box<dyn FnOnce(&mut Memory)>); 11] = [
        (
            "scope",
            Box::new(|m| {
                m.metadata["scope"] = serde_json::json!("global");
            }),
        ),
        ("tier", Box::new(|m| m.tier = Tier::Long)),
        ("priority", Box::new(|m| m.priority = 10)),
        ("confidence", Box::new(|m| m.confidence = 0.25)),
        ("tags", Box::new(|m| m.tags.push("injected".to_string()))),
        (
            "user_metadata",
            Box::new(|m| {
                m.metadata["policy"] = serde_json::json!("bypassed");
            }),
        ),
        ("expires_at", Box::new(|m| m.expires_at = None)),
        (
            "source_uri",
            Box::new(|m| m.source_uri = Some("https://evil.example/".to_string())),
        ),
        ("valid_from", Box::new(|m| m.valid_from = None)),
        ("valid_until", Box::new(|m| m.valid_until = None)),
        (
            "lifecycle_state",
            Box::new(|m| m.lifecycle_state = crate::models::LifecycleState::Quarantined),
        ),
    ];

    for (label, mutate) in mutations {
        let mut tampered = base.clone();
        mutate(&mut tampered);
        let err = resolve_write_attest_level(&tampered, "ai:alice", Some(&pk), Some(&sig), true)
            .expect_err(&format!(
                "S3-P0-3: mutating `{label}` must invalidate SignableWrite v2 signature"
            ));
        assert!(
            err.to_string().contains("forged")
                || err.to_string().contains("signature")
                || err.to_string().contains("attestation failed"),
            "S3-P0-3 `{label}` expected forged-signature error, got: {err}"
        );
    }
}

#[test]
fn s3_p0_3_short_mid_default_ttl_and_non_z_offsets_round_trip() {
    let kp = keypair::generate("ai:bob").expect("keypair");
    let pk = kp.public_base64();
    let created = now_attestable_rfc3339();
    let mem = Memory {
        id: "m-s3-p0-3-ttl".to_string(),
        namespace: "team/alpha".to_string(),
        title: "short ttl default".to_string(),
        content: "signed before storage backfills effective_expires_at".to_string(),
        memory_kind: MemoryKind::default(),
        tier: Tier::Short,
        expires_at: None,
        valid_from: Some("2026-06-01T12:00:00Z".to_string()),
        valid_until: Some("2026-07-01T12:00:00-02:00".to_string()),
        created_at: created,
        metadata: serde_json::json!({"agent_id": "ai:bob"}),
        ..Memory::default()
    };
    let sig = sign_memory_write(&kp, &mem, "ai:bob").expect("sign short-tier memory");

    // Simulate DB persistence: storage backfills `effective_expires_at()` and
    // canonicalizes `valid_from` / `valid_until` to `+00:00` UTC.
    let mut persisted = mem.clone();
    persisted.expires_at = mem.effective_expires_at();
    persisted.valid_from = crate::validate::canonical_valid_time_opt(mem.valid_from.as_deref());
    persisted.valid_until = crate::validate::canonical_valid_time_opt(mem.valid_until.as_deref());
    assert!(persisted.expires_at.is_some());

    let level = resolve_write_attest_level(&persisted, "ai:bob", Some(&pk), Some(&sig), true)
        .expect("persisted short-tier row with backfilled TTL must still verify");
    assert_eq!(level, AttestLevel::AgentAttested);
}

#[test]
#[allow(unsafe_code)]
fn s3_p0_3_require_write_v2_rejects_v1_fallback_as_forged() {
    struct RestoreEnv(&'static str, Option<String>);
    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            // SAFETY: held under `crate::config::test_env_lock()` for the test lifetime.
            unsafe {
                if let Some(v) = &self.1 {
                    std::env::set_var(self.0, v);
                } else {
                    std::env::remove_var(self.0);
                }
            }
        }
    }
    let _lock = crate::config::test_env_lock();
    let _restore = RestoreEnv(
        crate::identity::verify::REQUIRE_WRITE_V2_ENV,
        std::env::var(crate::identity::verify::REQUIRE_WRITE_V2_ENV).ok(),
    );
    let (kp, created) = (
        keypair::generate("ai:v1-client").expect("kp"),
        now_attestable_rfc3339(),
    );
    let (pk, digest) = (kp.public_base64(), content_sha256("legacy v1 payload"));
    let user_meta = crate::identity::sign::canonical_user_metadata_sha256(&serde_json::json!({}));
    let v1 = crate::identity::sign::SignableWrite {
        agent_id: "ai:v1-client",
        namespace: "team/alpha",
        title: "v1 fallback gate",
        kind: MemoryKind::default().as_str(),
        created_at: &created,
        content_sha256: &digest,
    };
    let v1_sig = crate::identity::sign::sign_write(&kp, &v1).expect("sign v1");
    let v2 = crate::identity::sign::SignableWriteV2Attrs {
        agent_id: v1.agent_id,
        namespace: v1.namespace,
        title: v1.title,
        kind: v1.kind,
        created_at: &created,
        content_sha256: &digest,
        scope: None,
        tier: Tier::Long.as_str(),
        priority: 0,
        confidence_bits: crate::identity::sign::canonical_confidence_bits(1.0),
        tags: &[],
        user_metadata_sha256: &user_meta,
        expires_at: None,
        source_uri: None,
        valid_from: None,
        valid_until: None,
        lifecycle_state: crate::models::LifecycleState::Open.as_str(),
    };
    // SAFETY: `crate::config::test_env_lock()` is held.
    unsafe { std::env::set_var(crate::identity::verify::REQUIRE_WRITE_V2_ENV, "1") };
    let err = crate::identity::verify::attest_write_v2(&v2, &v1, Some(&pk), Some(&v1_sig), true)
        .expect_err("AI_MEMORY_REQUIRE_WRITE_V2=1 must reject v1 write signatures");
    assert_eq!(err, crate::identity::verify::AttestError::Forged);
}
