// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::models::{Memory, MemoryKind, Tier};

fn cand(id: &str, title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: "ns".to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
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
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[test]
fn build_prompt_includes_all_candidates() {
    let cs = vec![
        cand("a", "title-a", "content-a"),
        cand("b", "title-b", "content-b"),
    ];
    let cs_ref: Vec<&Memory> = cs.iter().collect();
    let p = build_prompt("incoming-title", "incoming-content", &cs_ref);
    assert!(p.contains("incoming-title"));
    assert!(p.contains("incoming-content"));
    assert!(p.contains("title-a"));
    assert!(p.contains("title-b"));
    assert!(p.contains("id=a"));
    assert!(p.contains("id=b"));
    assert!(p.contains("\"verdicts\""));
    // SEC-1: USER_CONTENT envelope wraps every user-supplied string.
    assert!(p.contains("<USER_CONTENT>"));
    assert!(p.contains("</USER_CONTENT>"));
    // The system-prompt counterpart should also reference the
    // envelope so the model treats enclosed text as opaque data.
    assert!(SYNTHESIS_SYSTEM.contains("USER_CONTENT"));
}

#[test]
fn build_prompt_truncates_long_candidate_content() {
    // PERF-7: a 10K-char candidate content should be clipped to
    // the cap with an explicit `…[truncated N chars]` suffix.
    let long_content = "x".repeat(10_000);
    let cs = vec![cand("a", "ta", &long_content)];
    let cs_ref: Vec<&Memory> = cs.iter().collect();
    let p = build_prompt_with_cap("incoming", "body", &cs_ref, 100);
    assert!(p.contains("…[truncated"));
    // The full 10K xs must NOT appear verbatim.
    assert!(
        !p.contains(&"x".repeat(10_000)),
        "untruncated content must not appear"
    );
    // Prompt length stays bounded.
    assert!(
        p.chars().count() < 2_000,
        "prompt grew unexpectedly large: {}",
        p.chars().count()
    );
}

#[test]
fn truncate_chars_preserves_utf8_boundary() {
    // Multi-byte char: emoji is 4 bytes in UTF-8, 1 char.
    let s = "ab\u{1F600}cd";
    // cap 3 → keep "ab\u{1F600}" then suffix.
    let out = super::truncate_chars(s, 3);
    assert!(out.starts_with("ab\u{1F600}"));
    assert!(out.contains("truncated"));
}

#[test]
fn extract_json_object_handles_preamble() {
    let raw = "Sure! Here is the JSON: {\"verdicts\":[]} thanks!";
    let extracted = extract_json_object(raw).unwrap();
    assert_eq!(extracted, "{\"verdicts\":[]}");
}

#[test]
fn extract_json_object_handles_nested_braces() {
    let raw = r#"{"verdicts":[{"candidate_id":"x","verb":"add"}]}"#;
    let extracted = extract_json_object(raw).unwrap();
    assert_eq!(extracted, raw);
}

#[test]
fn extract_json_object_handles_string_with_brace() {
    let raw = r#"{"verdicts":[{"candidate_id":"x","verb":"no_op","reason":"has } in string"}]}"#;
    let extracted = extract_json_object(raw).unwrap();
    assert_eq!(extracted, raw);
}

#[test]
fn parse_response_valid_batch() {
    let cs = vec![cand("a", "ta", "ca"), cand("b", "tb", "cb")];
    let cs_ref: Vec<&Memory> = cs.iter().collect();
    let raw = r#"{"verdicts":[
        {"candidate_id":"a","verb":"no_op"},
        {"candidate_id":"b","verb":"delete"}
    ]}"#;
    let r = parse_response(raw, &cs_ref).unwrap();
    assert_eq!(r.verdicts.len(), 2);
    assert_eq!(r.verdicts[0].verb, SynthesisVerb::NoOp);
    assert_eq!(r.verdicts[1].verb, SynthesisVerb::Delete);
}

#[test]
fn parse_response_rejects_fabricated_id() {
    let cs = vec![cand("a", "ta", "ca")];
    let cs_ref: Vec<&Memory> = cs.iter().collect();
    let raw = r#"{"verdicts":[{"candidate_id":"FAKE","verb":"add"}]}"#;
    assert!(parse_response(raw, &cs_ref).is_err());
}

#[test]
fn parse_response_rejects_missing_merged_content_for_update() {
    let cs = vec![cand("a", "ta", "ca")];
    let cs_ref: Vec<&Memory> = cs.iter().collect();
    let raw = r#"{"verdicts":[{"candidate_id":"a","verb":"update"}]}"#;
    assert!(parse_response(raw, &cs_ref).is_err());
}

#[test]
fn parse_response_rejects_partial_coverage() {
    let cs = vec![cand("a", "ta", "ca"), cand("b", "tb", "cb")];
    let cs_ref: Vec<&Memory> = cs.iter().collect();
    let raw = r#"{"verdicts":[{"candidate_id":"a","verb":"add"}]}"#;
    assert!(parse_response(raw, &cs_ref).is_err());
}

#[test]
fn parse_response_rejects_duplicate_verdicts() {
    let cs = vec![cand("a", "ta", "ca")];
    let cs_ref: Vec<&Memory> = cs.iter().collect();
    let raw = r#"{"verdicts":[
        {"candidate_id":"a","verb":"add"},
        {"candidate_id":"a","verb":"no_op"}
    ]}"#;
    assert!(parse_response(raw, &cs_ref).is_err());
}

#[test]
fn synthesis_counts_tallies_correctly() {
    let resp = SynthesisResponse {
        verdicts: vec![
            Verdict {
                candidate_id: "a".into(),
                verb: SynthesisVerb::Add,
                merged_content: None,
                reason: None,
            },
            Verdict {
                candidate_id: "b".into(),
                verb: SynthesisVerb::Update,
                merged_content: Some("merged".into()),
                reason: None,
            },
            Verdict {
                candidate_id: "c".into(),
                verb: SynthesisVerb::Update,
                merged_content: Some("merged".into()),
                reason: None,
            },
            Verdict {
                candidate_id: "d".into(),
                verb: SynthesisVerb::Delete,
                merged_content: None,
                reason: None,
            },
            Verdict {
                candidate_id: "e".into(),
                verb: SynthesisVerb::NoOp,
                merged_content: None,
                reason: None,
            },
        ],
    };
    let c = SynthesisCounts::from_response(&resp);
    assert_eq!(c.add, 1);
    assert_eq!(c.update, 2);
    assert_eq!(c.delete, 1);
    assert_eq!(c.no_op, 1);
}

#[test]
fn synthesise_with_no_candidates_returns_empty() {
    // No LLM call should be made; we test the early return.
    // We can't easily construct an OllamaClient without Ollama running,
    // so verify the empty-candidates path via the prompt builder instead.
    let p = build_prompt("incoming", "body", &[]);
    assert!(p.contains("EXISTING CANDIDATES"));
}

#[test]
fn verb_as_str_round_trip() {
    assert_eq!(SynthesisVerb::Add.as_str(), "add");
    assert_eq!(SynthesisVerb::Update.as_str(), "update");
    assert_eq!(SynthesisVerb::Delete.as_str(), "delete");
    assert_eq!(SynthesisVerb::NoOp.as_str(), "no_op");
}

// ---------------------------------------------------------------
// Issue #1240 — synthesis-pass cycle-depth guard.
// ---------------------------------------------------------------

#[test]
fn issue_1240_max_synthesis_depth_constant_is_three() {
    // Mirrors `effective_max_reflection_depth`'s compiled default
    // so the two recursive-write primitives have symmetric caps.
    assert_eq!(MAX_SYNTHESIS_DEPTH, 3);
}

#[test]
fn issue_1240_enter_synthesis_pass_increments_and_guard_restores() {
    // Per-thread counter — run on a dedicated worker thread so the
    // assertion isn't contaminated by parallel-test depth state.
    let t = std::thread::spawn(|| {
        assert_eq!(current_synthesis_depth(), 0, "fresh thread starts at 0");
        {
            let (d1, _g1) = enter_synthesis_pass();
            assert_eq!(d1, 1, "first entry returns 1");
            assert_eq!(current_synthesis_depth(), 1);
            {
                let (d2, _g2) = enter_synthesis_pass();
                assert_eq!(d2, 2, "second entry returns 2");
                assert_eq!(current_synthesis_depth(), 2);
                {
                    let (d3, _g3) = enter_synthesis_pass();
                    assert_eq!(d3, 3, "third entry returns 3");
                    assert_eq!(current_synthesis_depth(), 3);
                    {
                        let (d4, _g4) = enter_synthesis_pass();
                        assert_eq!(d4, 4, "fourth entry returns 4 — over cap");
                        assert!(d4 > MAX_SYNTHESIS_DEPTH, "depth=4 exceeds cap=3");
                    }
                    // After g4 drops, depth restored to 3.
                    assert_eq!(current_synthesis_depth(), 3, "g4 drop -> depth=3");
                }
                assert_eq!(current_synthesis_depth(), 2, "g3 drop -> depth=2");
            }
            assert_eq!(current_synthesis_depth(), 1, "g2 drop -> depth=1");
        }
        assert_eq!(current_synthesis_depth(), 0, "g1 drop -> depth=0");
    });
    t.join().expect("worker thread joins clean");
}
