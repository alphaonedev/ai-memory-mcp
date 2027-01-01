// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10882` — Kani Rust MIR Bounded Model-Checking Proof Harnesses for the
//! `ai-memory v1.1.0` A2A 1.0 + PQC Trust Kernel (`crates/ai-memory-a2a`).
//!
//! Run with:
//! `cargo kani -p ai-memory-a2a`
//!
//! Paired with unbounded Lean 4 proofs (`proofs/lean/A2aTrustKernel.lean`, `0 sorry`)
//! and Rust <-> Lean differential oracle verification.

use crate::agent_card_jws::{PinnedJwsAlg, check_selective_card_verified, classify_jws_alg_bytes};
use crate::attestation::{
    A2aAttestationError, A2aAttestationPolicy, A2aAttestationSuite, advance_sse_cursor,
    canonical_attestation_bytes, canonical_attestation_bytes_v2, check_wire_suite_gate,
    evaluate_missing_envelope, evaluate_signature_outcomes, is_timestamp_within_skew,
    resolve_required_suite_flags, validate_startup_policy,
};
use crate::error::http_status_for;
use crate::public_url::{valid_port_bytes, valid_reg_name_bytes};
use crate::rpc::{history_length, is_supported_version_bytes};
use crate::wire::{TaskState, error_code};

fn any_suite() -> A2aAttestationSuite {
    match kani::any::<u8>() % 3 {
        0 => A2aAttestationSuite::Ed25519,
        1 => A2aAttestationSuite::HybridEd25519MlDsa87,
        _ => A2aAttestationSuite::MlDsa87,
    }
}

fn any_opt_suite() -> Option<A2aAttestationSuite> {
    if kani::any::<bool>() {
        Some(any_suite())
    } else {
        None
    }
}

fn any_task_state() -> TaskState {
    match kani::any::<u8>() % 9 {
        0 => TaskState::Unspecified,
        1 => TaskState::Submitted,
        2 => TaskState::Working,
        3 => TaskState::Completed,
        4 => TaskState::Failed,
        5 => TaskState::Canceled,
        6 => TaskState::InputRequired,
        7 => TaskState::Rejected,
        _ => TaskState::AuthRequired,
    }
}

/// Theorem 1 & 2: Monotonic PQC anti-downgrade and empty-key rejection across
/// ALL `(has_ed, has_pq, min_suite)` combinations.
#[kani::proof]
fn kani_t01_resolve_required_suite_anti_downgrade() {
    let has_ed: bool = kani::any();
    let has_pq: bool = kani::any();
    let min_suite = any_suite();

    let res = resolve_required_suite_flags(has_ed, has_pq, min_suite);
    let expected = match (has_ed, has_pq, min_suite) {
        (false, false, _) => Err(A2aAttestationError::UnknownKey),
        (true, false, A2aAttestationSuite::Ed25519) => Ok(A2aAttestationSuite::Ed25519),
        (true, false, _) => Err(A2aAttestationError::SuiteDowngrade),
        (false, true, _) => Ok(A2aAttestationSuite::MlDsa87),
        (true, true, A2aAttestationSuite::MlDsa87) => Ok(A2aAttestationSuite::MlDsa87),
        (true, true, _) => Ok(A2aAttestationSuite::HybridEd25519MlDsa87),
    };
    assert_eq!(res, expected);
    if let Ok(req) = res {
        assert!(req.security_rank() >= min_suite.security_rank());
    }
}

/// Theorem 3: Hardened (`asi-hard`) and cross-org sovereign startup policy
/// fails closed whenever `required && !has_keys`.
#[kani::proof]
fn kani_t02_policy_resolve_and_startup_fail_closed() {
    let is_asi_hard: bool = kani::any();
    let cross_org: bool = kani::any();
    let has_keys: bool = kani::any();

    let policy = A2aAttestationPolicy::resolve(is_asi_hard, cross_org);
    assert_eq!(policy.required, is_asi_hard || cross_org);
    assert_eq!(policy.cross_org_sovereign, cross_org);

    let boot = validate_startup_policy(policy, has_keys);
    if policy.required && !has_keys {
        assert_eq!(boot, Err(A2aAttestationError::MissingVerifyingKeys));
    } else {
        assert!(boot.is_ok());
    }
}

/// Theorem 4: Wire `suite` is advisory only and NEVER weakens enrolled PQC
/// authority (Spec §2.4), AND classical Ed25519 still enforces signature
/// presence & exact suite parity (zero mutant survival, #10882 Round-1 audit).
#[kani::proof]
fn kani_t03_wire_suite_never_weakens_authority() {
    let required = any_suite();
    let declared = any_opt_suite();
    let has_ed_sig: bool = kani::any();
    let has_pq_sig: bool = kani::any();

    let res = check_wire_suite_gate(required, declared, has_ed_sig, has_pq_sig);
    match required {
        A2aAttestationSuite::Ed25519 => {
            let expected_ok = has_ed_sig
                && !has_pq_sig
                && matches!(declared, None | Some(A2aAttestationSuite::Ed25519));
            assert_eq!(res.is_ok(), expected_ok);
            if has_pq_sig && has_ed_sig {
                assert_eq!(res, Err(A2aAttestationError::SuiteMismatch));
            }
        }
        A2aAttestationSuite::HybridEd25519MlDsa87 => {
            let expected_ok = declared == Some(A2aAttestationSuite::HybridEd25519MlDsa87)
                && has_ed_sig
                && has_pq_sig;
            assert_eq!(res.is_ok(), expected_ok);
            if declared.is_none()
                || declared.is_some_and(|d| d.security_rank() < required.security_rank())
            {
                assert_eq!(res, Err(A2aAttestationError::SuiteDowngrade));
            }
        }
        A2aAttestationSuite::MlDsa87 => {
            let expected_ok = declared == Some(A2aAttestationSuite::MlDsa87) && has_pq_sig;
            assert_eq!(res.is_ok(), expected_ok);
            if declared.is_none()
                || declared.is_some_and(|d| d.security_rank() < required.security_rank())
            {
                assert_eq!(res, Err(A2aAttestationError::SuiteDowngrade));
            }
        }
    }
}

/// Theorem 5: Strict AND semantics for Hybrid Ed25519 + ML-DSA-87 admission.
#[kani::proof]
fn kani_t04_hybrid_strict_and_admission() {
    let required = any_suite();
    let ed_ok: bool = kani::any();
    let pq_ok: bool = kani::any();

    let res = evaluate_signature_outcomes(required, ed_ok, pq_ok);
    match required {
        A2aAttestationSuite::Ed25519 => assert_eq!(res.is_ok(), ed_ok),
        A2aAttestationSuite::HybridEd25519MlDsa87 => assert_eq!(res.is_ok(), ed_ok && pq_ok),
        A2aAttestationSuite::MlDsa87 => assert_eq!(res.is_ok(), pq_ok),
    }
}

/// Theorem 5b: Missing-envelope policy gate (`evaluate_missing_envelope`, called
/// directly as the first step of `verify_request_attestation_pqc`) NEVER elevates
/// an unattested request above `claimed` (weight `0.0`), and ALWAYS refuses
/// unattested requests with `RequiredMissing` whenever `policy.required == true`.
#[kani::proof]
fn kani_t05_unattested_entry_point_fail_closed_and_zero_weight() {
    let is_asi_hard: bool = kani::any();
    let cross_org: bool = kani::any();
    let policy = A2aAttestationPolicy::resolve(is_asi_hard, cross_org);

    let res = evaluate_missing_envelope(policy);
    if policy.required {
        assert!(matches!(res, Err(A2aAttestationError::RequiredMissing)));
    } else {
        match res {
            Ok(out) => {
                let lbl = out.label().as_bytes();
                assert!(lbl.len() == 7 && lbl[0] == b'c' && lbl[6] == b'd');
                assert!(out.m13_weight() == 0.0);
                assert!(out.kid().is_none());
                assert!(out.suite().is_none());
            }
            Err(_) => panic!("permissive interop must accept unattested as claimed"),
        }
    }
}

/// Theorem 6: Cross-version domain separation between `canonical_attestation_bytes`
/// (v1) and `canonical_attestation_bytes_v2` (v2) over arbitrary symbolic payloads
/// and all suites (byte 22 is `'1'` in v1 vs `'2'` in v2 => `v1 != v2`).
#[kani::proof]
fn kani_t06_canonical_v1_v2_domain_separation() {
    let p1: [u8; 2] = kani::any();
    let p2: [u8; 2] = kani::any();
    let suite = any_suite();
    let v1 = canonical_attestation_bytes("a", "k", "t", &p1);
    let v2 = canonical_attestation_bytes_v2("a", "k", "t", suite, &p2);
    assert_eq!(v1[22], b'1');
    assert_eq!(v2[22], b'2');
    assert_ne!(v1[22], v2[22]);
}

/// Theorem 7a: Length-prefixed framing prevents boundary-shift collisions
/// (`"a"+"bc"` vs `"ab"+"c"`) across ALL suites and ALL symbolic payload bytes
/// (unbounded length `< 2^32` injectivity proved in Lean 4).
#[kani::proof]
fn kani_t07a_canonical_v2_boundary_shift_collision_free() {
    let s1 = any_suite();
    let s2 = any_suite();
    let p1: u8 = kani::any();
    let p2: u8 = kani::any();

    let shift_left = canonical_attestation_bytes_v2("a", "bc", "t", s1, &[p1]);
    let shift_right = canonical_attestation_bytes_v2("ab", "c", "t", s2, &[p2]);
    // Byte 27 is the low byte of the big-endian u32 length prefix of `agent_id`:
    // 1 for "a" vs 2 for "ab" => shift_left != shift_right unconditionally.
    assert_eq!(shift_left[27], 1);
    assert_eq!(shift_right[27], 2);
    assert_ne!(shift_left[27], shift_right[27]);
}

/// Theorem 7b: Distinct suite or distinct payload byte ALWAYS yields distinct
/// canonical v2 bytes on `canonical_attestation_bytes_v2`.
#[kani::proof]
fn kani_t07b_canonical_v2_suite_and_payload_injective() {
    let suites = [
        A2aAttestationSuite::Ed25519,
        A2aAttestationSuite::HybridEd25519MlDsa87,
        A2aAttestationSuite::MlDsa87,
    ];
    let p1: u8 = kani::any();
    let p2: u8 = kani::any();

    for s1 in suites {
        for s2 in suites {
            let a = canonical_attestation_bytes_v2("a", "k", "t", s1, &[p1]);
            let b = canonical_attestation_bytes_v2("a", "k", "t", s2, &[p2]);
            if a.len() == b.len() {
                // Suite string starts at offset 24 + (4+1) + (4+1) + (4+1) + 4 = 43.
                // Payload byte is always the last byte `len - 1`.
                let same_suite_first_byte = a[43] == b[43];
                let same_payload_byte = a[a.len() - 1] == b[b.len() - 1];
                if same_suite_first_byte && same_payload_byte {
                    assert_eq!(s1, s2);
                    assert_eq!(p1, p2);
                }
            } else {
                assert_ne!(s1, s2);
            }
        }
    }
}

/// Theorem 8 & 9: A2A TaskState terminal vs non-terminal CAS partition and
/// terminal-absorbing safety across all 9 TaskState variants via production
/// `crate::can_cas_transition_state`.
#[kani::proof]
fn kani_t08_task_state_terminal_partition_and_no_escape() {
    let s = any_task_state();
    let is_term = s.is_terminal();
    let can_cas = crate::can_cas_transition_state(&s);
    // Exact terminal classification (kills `is_terminal(_) -> false` mutant).
    let expected_term = matches!(
        s,
        TaskState::Completed | TaskState::Failed | TaskState::Canceled | TaskState::Rejected
    );
    assert_eq!(is_term, expected_term);
    let expected_cas = matches!(s, TaskState::Submitted | TaskState::Working);
    assert_eq!(can_cas, expected_cas);
    // Disjoint partition & terminal absorbing.
    assert!(!(is_term && can_cas));
}

/// Theorem 10: Exhaustive symbolic proof over ALL possible byte slices of length
/// 0..=10 (incl. 10-byte slices killing prefix-match mutants) that
/// `classify_jws_alg_bytes` accepts ONLY `b"EdDSA"` and `b"ML-DSA-87"`.
#[kani::proof]
fn kani_t09_jws_alg_pinning_fail_closed() {
    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 10);
    let slice = &buf[..len];

    match classify_jws_alg_bytes(slice) {
        Some(PinnedJwsAlg::EdDsa) => assert_eq!(slice, b"EdDSA"),
        Some(PinnedJwsAlg::MlDsa87) => assert_eq!(slice, b"ML-DSA-87"),
        None => {
            assert_ne!(slice, b"EdDSA");
            assert_ne!(slice, b"ML-DSA-87");
        }
    }
}

/// Theorem 11: Selective Agent Card JWS pin soundness over arbitrary counts
/// (fail-closed on `(false, false)` — zero-signature accept impossible).
#[kani::proof]
fn kani_t10_jws_selective_pin_soundness() {
    let require_ed: bool = kani::any();
    let require_pq: bool = kani::any();
    let verified_ed: usize = kani::any();
    let verified_pq: usize = kani::any();

    let res = check_selective_card_verified(require_ed, require_pq, verified_ed, verified_pq);
    let expected_ok = (require_ed || require_pq)
        && (!require_ed || verified_ed >= 1)
        && (!require_pq || verified_pq >= 1);
    assert_eq!(res.is_ok(), expected_ok);
}

/// Theorem 12: SSE monotonic cursor advancement guarantees strictly increasing
/// emitted sequence numbers, zero duplicates, and zero cursor regressions across
/// arbitrary `i64` sequences (including `i64::MIN` / `i64::MAX`).
#[kani::proof]
fn kani_t11_sse_cursor_monotonicity_no_duplicates() {
    let mut cursor: i64 = kani::any();
    let s1: i64 = kani::any();
    let s2: i64 = kani::any();
    let s3: i64 = kani::any();

    let mut emitted = [0i64; 3];
    let mut count = 0usize;
    for s in [s1, s2, s3] {
        let prev = cursor;
        if let Some(next) = advance_sse_cursor(cursor, s) {
            assert_eq!(next, s);
            assert!(next > prev);
            cursor = next;
            emitted[count] = next;
            count += 1;
        } else {
            assert!(s <= prev);
        }
    }
    if count >= 2 {
        assert!(emitted[0] < emitted[1]);
    }
    if count == 3 {
        assert!(emitted[1] < emitted[2]);
    }
}

/// Theorem 12b: Overflow-free symmetric timestamp skew check across the ENTIRE
/// `i64` domain (including `i64::MIN` and `i64::MAX`), verifying exact
/// `|now - env| <= MAX_ATTESTATION_SKEW_SECS` biconditional (kills always-true mutant).
#[kani::proof]
fn kani_t12_timestamp_skew_window_symmetric_overflow_free() {
    let now_secs: i64 = kani::any();
    let env_secs: i64 = kani::any();

    let a = is_timestamp_within_skew(now_secs, env_secs);
    let b = is_timestamp_within_skew(env_secs, now_secs);
    assert_eq!(a, b);
    let dist: u128 = (i128::from(now_secs) - i128::from(env_secs)).unsigned_abs();
    let expected = dist <= (crate::attestation::MAX_ATTESTATION_SKEW_SECS as u128);
    assert_eq!(a, expected);
}

/// Theorem 13: Exhaustive symbolic proof over ALL byte arrays of length `0..=6`
/// on `public_url::valid_port_bytes` (exact `1..=65535` numeric biconditional)
/// AND all 256 byte values on `public_url::valid_reg_name_bytes` (exact RFC 3986
/// unreserved + sub-delims biconditional).
#[kani::proof]
#[kani::unwind(8)]
fn kani_t13_public_url_port_and_reg_name_fail_closed() {
    let pbuf: [u8; 6] = kani::any();
    let plen: usize = kani::any();
    kani::assume(plen <= 6);
    let pslice = &pbuf[..plen];

    let mut all_digits = plen >= 1 && plen <= 5 && !(plen > 1 && pslice[0] == b'0');
    let mut acc: u32 = 0;
    let mut i = 0;
    while i < plen {
        if pslice[i] >= b'0' && pslice[i] <= b'9' {
            if all_digits {
                acc = acc * 10 + u32::from(pslice[i] - b'0');
            }
        } else {
            all_digits = false;
        }
        i += 1;
    }
    let expected_port = all_digits && acc >= 1 && acc <= 65535;
    assert_eq!(valid_port_bytes(pslice), expected_port);

    assert!(!valid_reg_name_bytes(b""));
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let ok_byte = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            )
    };
    assert_eq!(valid_reg_name_bytes(&[b0]), ok_byte(b0));
    assert_eq!(valid_reg_name_bytes(&[b0, b1]), ok_byte(b0) && ok_byte(b1));
}

/// Theorem 14: Exhaustive symbolic proof over the ENTIRE `Option<i32>` domain
/// (`2^32 + 1` values including `i32::MIN`, `-1`, `0`, `i32::MAX`) on
/// `rpc::history_length`.
#[kani::proof]
fn kani_t14_history_length_negative_refused_and_non_negative_exact() {
    let is_some: bool = kani::any();
    let raw = if is_some {
        Some(kani::any::<i32>())
    } else {
        None
    };
    let res = history_length(raw);
    match raw {
        None => assert!(matches!(res, Ok(None))),
        Some(n) if n < 0 => match res {
            Err(e) => {
                assert!(e.code == error_code::INVALID_PARAMS);
                assert!(e.http_status == 400);
            }
            Ok(_) => panic!("negative historyLength must fail closed"),
        },
        Some(n) => match res {
            Ok(Some(v)) => assert!(v == n as usize),
            _ => panic!("non-negative historyLength must convert losslessly"),
        },
    }
}

/// Theorem 15: Exhaustive symbolic proof over ALL byte arrays of length `0..=6`
/// that `rpc::is_supported_version_bytes` accepts ONLY exact `b"1.0"`.
#[kani::proof]
fn kani_t15_version_header_pinning_fail_closed() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    let slice = &buf[..len];
    let ok = is_supported_version_bytes(slice);
    let is_1_0 = slice.len() == 3 && slice[0] == b'1' && slice[1] == b'.' && slice[2] == b'0';
    assert_eq!(ok, is_1_0);
}

/// Theorem 16: Exhaustive symbolic proof over the ENTIRE `i32` domain (`2^32`
/// error codes) on `error::http_status_for`.
#[kani::proof]
fn kani_t16_http_status_table_total_and_valid() {
    let code: i32 = kani::any();
    let status = http_status_for(code);
    assert!(status == 200 || status == 400 || status == 404 || status == 500);
    if code == error_code::PARSE_ERROR || code == error_code::INVALID_REQUEST {
        assert_eq!(status, 200);
    } else if code == error_code::TASK_NOT_FOUND || code == error_code::METHOD_NOT_FOUND {
        assert_eq!(status, 404);
    } else if code == error_code::INTERNAL_ERROR || code == error_code::INVALID_AGENT_RESPONSE {
        assert_eq!(status, 500);
    } else {
        assert_eq!(status, 400);
    }
}
