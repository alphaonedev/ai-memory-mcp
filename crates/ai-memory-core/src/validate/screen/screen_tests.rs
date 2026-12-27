// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::detectors::looks_like_jwt;
use super::structured::{
    fold_screened_checkpoint, fold_screened_signal, receive_carveout_string_is_attestation_leaf,
};
use super::*;

fn kinds_of(content: &str) -> Vec<&'static str> {
    match screen(content) {
        ScreenOutcome::Clean => vec![],
        ScreenOutcome::Hit { kinds, .. } => kinds,
    }
}

fn redacted_of(content: &str) -> String {
    match screen(content) {
        ScreenOutcome::Clean => content.to_string(),
        ScreenOutcome::Hit { redacted, .. } => redacted,
    }
}

#[test]
fn detects_pem_private_key() {
    let c = "here is my key\n-----BEGIN RSA PRIVATE KEY-----\nMIIEbody+lines/AAAA\n-----END RSA PRIVATE KEY-----\nthanks";
    assert_eq!(kinds_of(c), vec![KIND_PEM_PRIVATE_KEY]);
    let r = redacted_of(c);
    assert!(r.contains(REDACTION_PLACEHOLDER), "{r}");
    assert!(!r.contains("MIIEbody"), "key body must be gone: {r}");
    assert!(r.contains("here is my key") && r.contains("thanks"));
}

#[test]
fn detects_aws_access_key() {
    let c = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE rest";
    assert_eq!(kinds_of(c), vec![KIND_AWS_ACCESS_KEY]);
    assert!(!redacted_of(c).contains("AKIAIOSFODNN7EXAMPLE"));
}

#[test]
fn detects_github_pat() {
    let c = "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    assert_eq!(kinds_of(c), vec![KIND_GITHUB_TOKEN]);
    assert!(!redacted_of(c).contains("ghp_abcdefghij"));
}

#[test]
fn detects_openai_and_xai_keys() {
    let c = "OPENAI=sk-proj-AbCdEf0123456789AbCdEf0123 and XAI=xai-AbCdEf0123456789AbCdEf0123";
    let k = kinds_of(c);
    assert!(k.contains(&KIND_OPENAI_KEY), "{k:?}");
    assert!(k.contains(&KIND_XAI_KEY), "{k:?}");
    let r = redacted_of(c);
    assert!(!r.contains("sk-proj-AbCdEf"), "{r}");
    assert!(!r.contains("xai-AbCdEf"), "{r}");
}

#[test]
fn detects_bearer_token() {
    let c = "Authorization: Bearer aGVsbG8td29ybGQtdG9rZW4tMTIzNDU2Nzg5";
    assert_eq!(kinds_of(c), vec![KIND_BEARER_TOKEN]);
}

#[test]
fn detects_jwt() {
    let c = "session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N";
    assert_eq!(kinds_of(c), vec![KIND_JWT]);
}

// ── Benign content must NOT be flagged (entropy is a tiebreak only) ──

#[test]
fn benign_uuid_not_flagged() {
    assert_eq!(
        screen("id = 550e8400-e29b-41d4-a716-446655440000"),
        ScreenOutcome::Clean
    );
}

#[test]
fn benign_git_sha_not_flagged() {
    assert_eq!(
        screen("commit d984544df68353b5f7baf203b73f917483742510"),
        ScreenOutcome::Clean
    );
    assert_eq!(screen("short sha aa03bc84"), ScreenOutcome::Clean);
}

#[test]
fn benign_base64_blob_not_flagged() {
    // A base64 image-thumbnail-shaped blob with no credential prefix.
    let c = "thumb=iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
    assert_eq!(screen(c), ScreenOutcome::Clean, "base64 blob must pass");
}

#[test]
fn benign_sk_low_entropy_placeholder_not_flagged() {
    // Doc placeholder: has the sk- prefix but low entropy / short.
    assert_eq!(screen("set sk-xxxxxxxxxxxxxxxxxxxx"), ScreenOutcome::Clean);
    assert_eq!(screen("example sk-your-key-here"), ScreenOutcome::Clean);
}

#[test]
fn benign_prose_not_flagged() {
    assert_eq!(
        screen("The quick brown fox jumps over the lazy dog. Bearer of bad news."),
        ScreenOutcome::Clean
    );
}

#[test]
fn mode_parse_roundtrip() {
    assert_eq!(SecretScreenMode::parse("OFF"), Some(SecretScreenMode::Off));
    assert_eq!(
        SecretScreenMode::parse(" redact "),
        Some(SecretScreenMode::Redact)
    );
    assert_eq!(
        SecretScreenMode::parse("Refuse"),
        Some(SecretScreenMode::Refuse)
    );
    assert_eq!(SecretScreenMode::parse("garbage"), None);
    assert_eq!(SecretScreenMode::default(), SecretScreenMode::Refuse);
}

#[test]
fn looks_like_jwt_pins_compact_jws() {
    assert!(looks_like_jwt(
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"
    ));
    assert!(!looks_like_jwt("eyJtoo-short"));
    assert!(!looks_like_jwt("not-a-jwt"));
}

#[test]
fn receive_carveout_leaf_preserves_jwt_and_clean_b64_not_credentials() {
    let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhaTp0ZXN0IiwiaWF0IjoxNzAwMDAwMDAwfQ.aGVsbG8td29ybGQtc2lnbmF0dXJl";
    let sig = "MEUCIQDk3l2bQm9xY7vN4pR8sT1uW0zA6cF5gH7jK9lM2nO3pQ==";
    let sk = "sk-proj-AbCdEf0123456789AbCdEf0123";
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEbody+AAAA\n-----END RSA PRIVATE KEY-----";
    assert!(receive_carveout_string_is_attestation_leaf(jwt));
    assert!(receive_carveout_string_is_attestation_leaf(sig));
    assert!(!receive_carveout_string_is_attestation_leaf(sk));
    assert!(!receive_carveout_string_is_attestation_leaf(pem));
    assert!(!receive_carveout_string_is_attestation_leaf(
        "-----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----"
    ));
}

#[test]
fn receive_redacts_credential_string_under_b64_key_b1() {
    // First-writer OnceLock: lib tests never seed the mode otherwise.
    set_screen_mode(SecretScreenMode::Redact);
    let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhaTp0ZXN0IiwiaWF0IjoxNzAwMDAwMDAwfQ.aGVsbG8td29ybGQtc2lnbmF0dXJl";
    let sig = "MEUCIQDk3l2bQm9xY7vN4pR8sT1uW0zA6cF5gH7jK9lM2nO3pQ==";
    let sk = "sk-proj-AbCdEf0123456789AbCdEf0123";
    let mem = crate::models::Memory {
        metadata: serde_json::json!({
            "attestation_b64": jwt,
            "host_signature_b64": sig,
            "api_key_b64": sk,
        }),
        ..Default::default()
    };
    let out = redact_memory_for_receive(&mem).expect("credential string leaf must change");
    assert_eq!(
        out.metadata
            .get("attestation_b64")
            .and_then(serde_json::Value::as_str),
        Some(jwt),
        "JWT string leaf must survive receive"
    );
    assert_eq!(
        out.metadata
            .get("host_signature_b64")
            .and_then(serde_json::Value::as_str),
        Some(sig),
        "bare-base64 signature must survive receive"
    );
    let leaked = out.metadata.to_string();
    assert!(
        !leaked.contains(sk),
        "credential-shaped *_b64 string must not persist; got {leaked}"
    );
    assert!(
        leaked.contains(REDACTION_PLACEHOLDER),
        "credential-shaped *_b64 string must be redacted; got {leaked}"
    );
}

#[test]
fn multiple_kinds_deduped_sorted() {
    let c = "k1 AKIAIOSFODNN7EXAMPLE k2 ghp_abcdefghijklmnopqrstuvwxyz0123456789 k3 ghp_zzzzzzzzzzzzzzzzzzzzzzzzzzaaaaaa1234";
    let k = kinds_of(c);
    // github appears twice but is deduped; sorted order.
    assert_eq!(k, vec![KIND_AWS_ACCESS_KEY, KIND_GITHUB_TOKEN]);
}

// ── FBL-16 regression: multi-PEM-block scan must terminate ──────────
//
// Pre-fix, `redact_pem_blocks` applied a rest-relative offset to the
// ORIGINAL `content` slice when advancing past a redacted block, so any
// content with 2+ equal-length PEM private-key blocks reproduced the
// identical `rest` forever — an infinite loop on the default caller
// write path (screen_for_caller runs on every store). Every hang-prone
// case below runs the screen on a worker thread and bounds it with
// `recv_timeout` so a regression FAILS (loudly) instead of wedging the
// test suite.

/// Timeout budget for the bounded-termination tests. Generous vs. the
/// microseconds the fixed O(n) scan needs, tight vs. a real hang.
const PEM_SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// One synthetic PEM private-key block. `body` varies the payload so
/// tests can cover equal-length AND unequal-length block sequences.
fn pem_key_block(body: &str) -> String {
    format!("-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----")
}

/// Run `screen` on a worker thread with a hang bound; returns the
/// redacted content (or the input for a Clean outcome).
fn redacted_of_bounded(content: &str) -> String {
    let owned = content.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let out = match screen(&owned) {
            ScreenOutcome::Clean => owned,
            ScreenOutcome::Hit { redacted, .. } => redacted,
        };
        // A send after the receiver timed out is fine — ignore it.
        let _ = tx.send(out);
    });
    rx.recv_timeout(PEM_SCAN_TIMEOUT)
        .expect("FBL-16 regression: redact_pem_blocks failed to terminate within the bound")
}

#[test]
fn fbl16_two_equal_adjacent_pem_blocks_terminate_and_redact() {
    // Two EQUAL-LENGTH blocks back-to-back — the exact non-advancing
    // cursor shape that looped forever pre-fix.
    let block = pem_key_block("AAAAAAAA");
    let c = format!("{block}{block}");
    let r = redacted_of_bounded(&c);
    assert_eq!(
        r.matches(REDACTION_PLACEHOLDER).count(),
        2,
        "both blocks redacted: {r}"
    );
    assert!(!r.contains("AAAAAAAA"), "no key bytes survive: {r}");
    assert!(!r.contains(PEM_BEGIN_MARKER), "no marker survives: {r}");
}

#[test]
fn fbl16_two_separated_pem_blocks_preserve_surrounding_text() {
    let c = format!(
        "prefix\n{}\nmiddle\n{}\nsuffix",
        pem_key_block("AAAAAAAA"),
        pem_key_block("AAAAAAAA")
    );
    let r = redacted_of_bounded(&c);
    assert_eq!(r.matches(REDACTION_PLACEHOLDER).count(), 2, "{r}");
    assert!(!r.contains("AAAAAAAA"), "{r}");
    assert!(
        r.contains("prefix") && r.contains("middle") && r.contains("suffix"),
        "benign text between blocks survives: {r}"
    );
}

#[test]
fn fbl16_three_and_many_pem_blocks_all_redacted() {
    // 3 blocks with distinct bodies (unequal lengths), then N=8 blocks
    // mixing adjacent and separated placements.
    let c3 = format!(
        "{} a {} b {}",
        pem_key_block("SHORT"),
        pem_key_block("MEDIUMMEDIUMMEDIUM"),
        pem_key_block("LONGLONGLONGLONGLONGLONGLONGLONG")
    );
    let r3 = redacted_of_bounded(&c3);
    assert_eq!(r3.matches(REDACTION_PLACEHOLDER).count(), 3, "{r3}");
    assert!(!r3.contains("SHORT") && !r3.contains("MEDIUM") && !r3.contains("LONG"));

    let n = 8;
    let mut cn = String::new();
    for i in 0..n {
        cn.push_str(&pem_key_block(&format!("KEYBODY{i:02}")));
        if i % 2 == 0 {
            cn.push_str("\nsep\n"); // alternate separated / adjacent
        }
    }
    let rn = redacted_of_bounded(&cn);
    assert_eq!(rn.matches(REDACTION_PLACEHOLDER).count(), n, "{rn}");
    assert!(!rn.contains("KEYBODY"), "no key bytes survive: {rn}");
}

#[test]
fn fbl16_benign_pem_certificate_untouched() {
    // PEM-looking NON-key content: no `PRIVATE KEY-----` marker, so the
    // screen never fires and the content passes through untouched.
    let c = "-----BEGIN CERTIFICATE-----\nMIIBcert+payload/AAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBcert+payload/BBBB\n-----END CERTIFICATE-----";
    assert_eq!(screen(c), ScreenOutcome::Clean, "cert-only PEM must pass");
}

#[test]
fn fbl16_fuzz_interleaved_partial_begin_markers_no_hang() {
    // Fuzz-style adversarial shapes: real key blocks interleaved with
    // PARTIAL / dangling BEGIN markers, header-only fragments, and
    // marker-adjacent noise. Assert bounded termination + no key bytes
    // surviving; exact placeholder placement is the fallback branch's
    // concern, not this test's.
    let cases = [
        // Dangling BEGIN before a full block.
        format!("-----BEGIN {}", pem_key_block("FUZZBODY1")),
        // Full block, then a header-only fragment (1 END marker — hits
        // the truncated-paste fallback).
        format!(
            "{}\n-----BEGIN EC PRIVATE KEY-----\ntruncated",
            pem_key_block("FUZZBODY2")
        ),
        // Partial BEGIN markers between two full equal blocks.
        format!(
            "-----BEGIN\n{}\n-----BEGIN NOISE\n{}\n-----BEGIN",
            pem_key_block("FUZZBODY3"),
            pem_key_block("FUZZBODY3")
        ),
        // Marker soup: repeated BEGIN fragments with no END at all.
        "-----BEGIN -----BEGIN -----BEGIN PRIVATE KEY-----".repeat(5),
        // Adjacent equal blocks wrapped in partial markers on both ends.
        format!(
            "-----BEGIN{}{}-----BEGIN",
            pem_key_block("FUZZBODY4"),
            pem_key_block("FUZZBODY4")
        ),
    ];
    for (i, c) in cases.iter().enumerate() {
        let r = redacted_of_bounded(c);
        assert!(
            !r.contains("FUZZBODY"),
            "case {i}: key bytes must not survive: {r}"
        );
    }
}

// ── #3049 — federation-receive coordination-plane folds ──────────
//
// These drive the PURE cores (`fold_screened_signal` /
// `fold_screened_checkpoint`) so they do not touch the process-global
// `SCREEN_MODE` OnceLock. The integration binary
// `tests/federation_receive_coord_screen_3049.rs` is the load-bearing
// `/sync/push` proof.

fn sample_signal(subject: &str) -> crate::models::Signal {
    crate::models::Signal {
        id: "sig-3049-unit".to_string(),
        namespace: "coord/screen".to_string(),
        from_agent: "ai:peer".to_string(),
        to_agent: None,
        subject: subject.to_string(),
        body: serde_json::json!({"hello": "world"}),
        signal_type: crate::models::SignalType::Notify,
        in_reply_to: None,
        correlation_id: None,
        reference_ids: serde_json::json!([]),
        created_at: 1_700_000_000,
        expires_at: None,
        delivered_at: None,
        read_at: None,
        acknowledged_at: None,
        signature: vec![0xAB; 64],
        sender_pubkey: vec![0xCD; 32],
    }
}

fn sample_checkpoint() -> crate::models::Checkpoint {
    crate::models::Checkpoint {
        id: "cp-3049-unit".to_string(),
        namespace: "coord/screen".to_string(),
        title: "needs approval".to_string(),
        condition_type: crate::models::ConditionType::Approval,
        condition: serde_json::json!({}),
        state: crate::models::CheckpointState::Resolved,
        created_by: "ai:peer".to_string(),
        resolved_by: Some("ai:peer".to_string()),
        resolution: Some("approved".to_string()),
        resolution_note: None,
        signature: vec![0xAB; 64],
        resolver_pubkey: vec![0xCD; 32],
        created_at: 1_700_000_000,
        deadline_at: None,
        resolved_at: Some(1_700_000_900),
        metadata: serde_json::Value::Null,
    }
}

#[test]
fn fold_screened_signal_redacted_subject_clears_attestation_3049() {
    let sig = sample_signal("clean subject");
    let out = fold_screened_signal(&sig, Some(REDACTION_PLACEHOLDER.to_string()), None, None)
        .expect("hit must clone");
    assert_eq!(out.subject, REDACTION_PLACEHOLDER);
    assert!(
        out.signature.is_empty() && out.sender_pubkey.is_empty(),
        "signed surface mutation MUST drop the presented attestation (#2340)"
    );
    assert_eq!(out.body, sig.body, "un-hit body is preserved");
}

#[test]
fn fold_screened_signal_clean_is_none_3049() {
    let sig = sample_signal("clean subject");
    assert!(
        fold_screened_signal(&sig, None, None, None).is_none(),
        "clean signal is a zero-copy None so the receive loop binds the original"
    );
    assert!(!sig.signature.is_empty(), "fixture itself stays signed");
}

/// #3278 + #10830 (`S3-P2-2`) — `SignableSignalV2` commits `reference_ids`
/// (`reference_ids_sha256`), so redacting `reference_ids` mutates the signed
/// surface and MUST clear the presented attestation.
#[test]
fn fold_screened_signal_reference_ids_hit_clears_attestation_s3_p2_2() {
    let sig = sample_signal("clean subject");
    let redacted_refs = serde_json::json!([REDACTION_PLACEHOLDER]);
    let out = fold_screened_signal(&sig, None, None, Some(redacted_refs.clone()))
        .expect("reference_ids hit must clone");
    assert_eq!(out.reference_ids, redacted_refs);
    assert!(
        out.signature.is_empty() && out.sender_pubkey.is_empty(),
        "a reference_ids hit mutates SignableSignalV2 and MUST clear signature/pubkey"
    );
    assert_eq!(out.subject, sig.subject, "un-hit subject preserved");
    assert_eq!(out.body, sig.body, "un-hit body preserved");
}

#[test]
fn fold_screened_checkpoint_condition_and_note_hits_clear_attestation_s3_p2_2() {
    let cp = sample_checkpoint();
    let cond_out = fold_screened_checkpoint(
        &cp,
        None,
        Some(serde_json::json!({"redacted": REDACTION_PLACEHOLDER})),
        None,
        None,
        None,
    )
    .expect("condition hit must clone");
    assert!(
        cond_out.signature.is_empty() && cond_out.resolver_pubkey.is_empty(),
        "redacting SignableCheckpointResolutionV2 `condition` MUST clear signature/pubkey"
    );

    let note_out = fold_screened_checkpoint(
        &cp,
        None,
        None,
        None,
        Some(REDACTION_PLACEHOLDER.to_string()),
        None,
    )
    .expect("resolution_note hit must clone");
    assert!(
        note_out.signature.is_empty() && note_out.resolver_pubkey.is_empty(),
        "redacting SignableCheckpointResolutionV2 `resolution_note` MUST clear signature/pubkey"
    );
}

#[test]
fn fold_screened_checkpoint_resolution_hit_clears_attestation_3049() {
    let cp = sample_checkpoint();
    let out = fold_screened_checkpoint(
        &cp,
        None,
        None,
        Some(REDACTION_PLACEHOLDER.to_string()),
        None,
        None,
    )
    .expect("hit must clone");
    assert_eq!(out.resolution.as_deref(), Some(REDACTION_PLACEHOLDER));
    assert!(
        out.signature.is_empty() && out.resolver_pubkey.is_empty(),
        "redacting the SIGNED `resolution` MUST drop the presented attestation"
    );
}

#[test]
fn fold_screened_checkpoint_title_hit_preserves_attestation_3049() {
    let cp = sample_checkpoint();
    let out = fold_screened_checkpoint(
        &cp,
        Some(REDACTION_PLACEHOLDER.to_string()),
        None,
        None,
        None,
        None,
    )
    .expect("hit must clone");
    assert_eq!(out.title, REDACTION_PLACEHOLDER);
    assert_eq!(
        out.signature, cp.signature,
        "a hit confined to unsigned fields (title) MUST keep the resolution attestation"
    );
    assert_eq!(out.resolver_pubkey, cp.resolver_pubkey);
    assert_eq!(out.resolution, cp.resolution);
}

/// Deterministic base62 body of `len` chars from a fixed seed (xorshift),
/// so entropy clears the floor without a random source.
fn seeded_body(seed: u64, len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut state = seed;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            ALPHABET[(state % ALPHABET.len() as u64) as usize] as char
        })
        .collect()
}

fn seeded_upper_alnum(seed: u64, len: usize) -> String {
    seeded_body(seed, len * 8)
        .chars()
        .filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        .take(len)
        .collect()
}

#[test]
fn prefix_inside_a_word_is_not_a_secret_8452() {
    let aws_tail = seeded_upper_alnum(11, AWS_KEY_BODY_LEN);
    let ghp_tail = seeded_body(12, 24);
    let xai_tail = seeded_body(13, 24);
    // The issue reproductions (task-, disk-, kiosk-, whisk-) carry `sk-`
    // inside a plain word: the byte before the prefix is a letter and
    // the whole run is letters, digits, hyphens and underscores.
    let cases = [
        "task-ownership-scoping-r3".to_string(),
        "disk-partition-layout-v2-main".to_string(),
        "kiosk-provisioning-2026-rollout".to_string(),
        "whisk-ingestion-pipeline-run".to_string(),
        "foo-bar-task-ownership-scoping-r3".to_string(),
        format!("xAKIA{aws_tail}"),
        format!("pAKIA{aws_tail}"),
        format!("fooxai-{xai_tail}"),
        format!("fooghp_{ghp_tail}"),
        format!("xgithub_pat_{ghp_tail}"),
        format!("fooBearer {xai_tail}"),
        // A digit before the prefix is part of the word (version tag).
        format!("v2sk-{xai_tail}"),
        format!("9AKIA{aws_tail}"),
        format!("build2ghp_{ghp_tail}"),
        format!("foo-bar2xai-{xai_tail}"),
    ];
    for text in &cases {
        assert_eq!(
            screen(text),
            ScreenOutcome::Clean,
            "mid-word prefix flagged: {text}"
        );
        assert!(
            screen_for_caller(text).is_ok(),
            "caller screen refused: {text}"
        );
        assert_eq!(
            redact_for_storage(text),
            None,
            "storage redact changed: {text}"
        );
    }
}

/// The run is the text since the last whitespace byte: each of the five
/// whitespace bytes ends it, an underscore stays inside it and a slash
/// ends the "plain word" property.
#[test]
fn run_structure_whitespace_underscore_slash_8452() {
    let body = seeded_body(21, 40);
    // A hyphen-joined word before a whitespace byte does not make the
    // run after it glued: `task-<key>` after the break is a plain word.
    for ws in ["\t", "\r", "\n", "\u{c}", "\u{b}", " "] {
        let text = format!("a/b{ws}task-ownership-scoping-r3");
        assert_eq!(screen(&text), ScreenOutcome::Clean, "ws break: {text:?}");
        let glued = format!("a/b{ws}xsk-{body}");
        assert_eq!(
            screen(&glued),
            ScreenOutcome::Clean,
            "ws run glued: {glued:?}"
        );
    }
    // An underscore inside the plain word keeps the run glued.
    let under = format!("my_xsk-{body}");
    assert_eq!(screen(&under), ScreenOutcome::Clean, "underscore: {under}");
    // A slash anywhere in the run makes the key a boundary.
    let slash = format!("path/xsk-{body}");
    assert!(
        matches!(screen(&slash), ScreenOutcome::Hit { .. }),
        "slash run must be detected: {slash}"
    );
    // Without the whitespace break the same word stays a boundary.
    let no_break = format!("a/bxsk-{body}");
    assert!(
        matches!(screen(&no_break), ScreenOutcome::Hit { .. }),
        "slash run must be detected: {no_break}"
    );
}

/// Fail-closed run rule (#8452, 3-agent vote 6def5ab6, memory 21ac4df1):
/// the detector is suppressed only for a plain word run. The leads below
/// include the six shapes earlier rounds pinned as benign (50%zz, a
/// backslash-xzz, a backslash-uwxyz, a backslash-q, a backslash-U with
/// non-hex digits, =zz): the rule now treats every one as a boundary.
#[test]
fn real_keys_after_a_separator_still_detected_8452() {
    let body = seeded_body(7, 40);
    let aws = format!("AKIA{}", seeded_upper_alnum(9, AWS_KEY_BODY_LEN));
    let secrets = [
        (format!("sk-{body}"), KIND_OPENAI_KEY),
        (format!("xai-{body}"), KIND_XAI_KEY),
        (format!("ghp_{body}"), KIND_GITHUB_TOKEN),
        (format!("github_pat_{body}"), KIND_GITHUB_TOKEN),
        (format!("Bearer {body}"), KIND_BEARER_TOKEN),
        (aws, KIND_AWS_ACCESS_KEY),
    ];
    let leads = [
        // separators and whitespace
        " ",
        "\t",
        "\r\n",
        "\"",
        "=",
        ":",
        "\n",
        "(",
        // hyphen and underscore are boundaries (#1844 contract)
        "-",
        "_",
        "tag-",
        "my_",
        "foo-bar-",
        // C, JSON and shell escapes
        "\\n",
        "\\t",
        "\\r",
        "\\f",
        "\\b",
        "\\0",
        "\\v",
        "\\a",
        "\\e",
        "\\042",
        "\\x22",
        "\\x1",
        "\\u0022",
        "\\U00000022",
        "\\3D",
        "\\N{ESC}",
        "\\",
        "\\q",
        // percent codes, quoted-printable, entities
        "%3D",
        "%22",
        "%2F",
        "%253D",
        "%2520",
        "%25253D",
        "%u0022",
        "%3",
        "%",
        "=3D",
        "=3d",
        "=20",
        "&#61",
        "&equals;",
        // terminal control sequences, raw, spelled out and caret form
        "\u{1b}[1m",
        "\u{1b}[0;32m",
        "\u{1b}[K",
        "\u{1b}[2K",
        "\u{1b}[?25l",
        "\u{1b}[H",
        "\r\u{1b}[2K",
        "\u{1b}[38:5:196m",
        "\u{1b}(B",
        "\\033[1m",
        "\\033[2K",
        "\\e[1m",
        "\\x1b[1m",
        "\\u001b[1m",
        "[1m",
        "^[[K",
        // base64 padding, non-ASCII, and the former benign spellings
        "AAAA==",
        "caf\u{e9}",
        "50%zz",
        "\\xzz",
        "\\uwxyz",
        "\\U0000zzzz",
        "=zz",
    ];
    for lead in leads {
        for (secret, kind) in &secrets {
            let text = format!("note{lead}{secret}");
            assert_eq!(kinds_of(&text), vec![*kind], "lead {lead:?} missed {kind}");
            assert!(!redacted_of(&text).contains(&body), "body leaked: {lead:?}");
        }
    }
    // Line start (no preceding byte at all).
    for (secret, kind) in &secrets {
        assert_eq!(kinds_of(secret), vec![*kind], "start of text missed {kind}");
    }
    // Whole-run property: a trigger byte far back in the run counts, a
    // word-only run does not.
    for far in [
        format!("a=bcdefg-task-{}", &secrets[0].0),
        format!("path/to/task-{}", &secrets[0].0),
        format!("a.b.c.d.e.f.xtask{}", &secrets[2].0),
    ] {
        assert!(!kinds_of(&far).is_empty(), "far trigger missed: {far}");
    }
}

/// Golden pin of the screened output (it feeds the cid and v2 attestation
/// preimages): representative fixtures, one per boundary class the
/// changelog names (#8452).
#[test]
fn screened_output_golden_per_boundary_class_8452() {
    let body = seeded_body(7, 40);
    let ph = "[REDACTED:secret]";
    let mut golden = vec![
        (format!("sk-{body}"), ph.to_string()),
        (format!("note sk-{body}"), format!("note {ph}")),
        (format!("KEY=ghp_{body}"), format!("KEY={ph}")),
        (format!("tag-sk-{body}"), format!("tag-{ph}")),
        (format!("my_ghp_{body}"), format!("my_{ph}")),
        (format!("a\u{1b}[1msk-{body}"), format!("a\u{1b}[1m{ph}")),
        (format!("[1msk-{body}"), format!("[1m{ph}")),
    ];
    // escapes, percent codes, quoted-printable, spelled colour codes and
    // a non-ASCII lead: `a<lead>sk-<body>` becomes `a<lead><placeholder>`
    for lead in [
        "\\n",
        "\\t",
        "\\r",
        "\\b",
        "\\f",
        "\\v",
        "\\0",
        "\\a",
        "\\e",
        "\\042",
        "\\x22",
        "\\u0022",
        "\\U00000022",
        "%3D",
        "%253D",
        "%2520",
        "%u0022",
        "=3D",
        "=20",
        "\\033[1m",
        "\\e[1m",
        "caf\u{e9}",
    ] {
        golden.push((format!("a{lead}sk-{body}"), format!("a{lead}{ph}")));
    }
    for (input, want) in &golden {
        assert_eq!(&redacted_of(input), want, "golden drifted for {input}");
    }
    // Mid-word: passes through byte-identical.
    for benign in [
        format!("task-{body} and fooxai-{body}"),
        format!("v2sk-{body}"),
        format!("build2ghp_{body}"),
    ] {
        assert_eq!(screen(&benign), ScreenOutcome::Clean, "{benign}");
        assert_eq!(redacted_of(&benign), benign);
    }
}

/// #8452 M1 / #9599 — whitespace-free repeated-prefix payloads at
/// `MAX_CONTENT_SIZE` (65,536 bytes) must stay strictly $O(N)$ under
/// `scan_meter`, never $\Theta(N^2)$.
#[test]
fn boundary_cursor_is_linear_on_whitespace_free_repeated_prefixes_8452() {
    let sk_payload = format!("a{}", "sk-".repeat(21_845));
    let akia_payload = format!("a{}", "AKIA".repeat(16_383));
    for payload in [&sk_payload, &akia_payload] {
        // Linear ceiling: generous constant multiple of payload.len()
        // (entropy_from_counts charges 256 bins per boundary candidate,
        // ~95 * len on `sk-` repeats), orders of magnitude below the
        // ~1.43e9 quadratic scan cost.
        let budget = (payload.len() as u64) * 128;
        scan_meter::arm(budget);
        let outcome = screen(payload);
        let cost = scan_meter::disarm();
        assert!(
            cost <= budget,
            "scan cost {cost} exceeded linear budget {budget}"
        );
        // Every prefix is glued after an ASCII alphanumeric in a plain
        // run (no whitespace, only [A-Za-z0-9-]), so nothing is redacted.
        assert_eq!(outcome, ScreenOutcome::Clean);
    }
}
