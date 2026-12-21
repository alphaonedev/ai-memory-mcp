// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// Unit tests — exercise the helpers that don't require a live curator.
// The full integration suite (mock curator + DB + hooks + signed_events)
// lives at `tests/atomisation.rs`.

use super::*;

#[test]
fn config_defaults_match_brief() {
    let c = AtomiserConfig::default();
    assert_eq!(c.default_max_atom_tokens, 200);
    assert_eq!(c.min_atoms_per_source, 2);
    assert_eq!(c.max_atoms_per_source, 10);
    assert_eq!(c.curator_max_retries, 3);
}

#[test]
fn atomise_error_display_shapes() {
    // Spot-check every variant renders without panicking.
    for e in [
        AtomiseError::NotFound,
        AtomiseError::AlreadyAtomised {
            source_id: "src".into(),
            existing_atom_ids: vec!["a".into(), "b".into()],
        },
        AtomiseError::TierLocked,
        AtomiseError::CuratorFailed("bad json".into()),
        AtomiseError::SourceTooSmall,
        AtomiseError::GovernanceRefused("policy".into()),
        AtomiseError::SignerError("no key".into()),
        AtomiseError::DbError("io".into()),
        AtomiseError::DepthExceeded {
            attempted: 4,
            cap: MAX_ATOMISATION_DEPTH,
        },
    ] {
        let s = format!("{e}");
        assert!(!s.is_empty());
    }
}

// ---- ARCH-5 (FX-6) — atomisation depth-cap invariants.

#[test]
fn max_atomisation_depth_matches_substrate_recursive_primitive_cap() {
    // The cap must match the rest of the recursive-primitive
    // discipline (reflection / synthesis ship at 3). A drift here
    // would mean the atomiser tolerates deeper recursion than its
    // sibling primitives — surfaced explicitly so a refactor that
    // bumps any of the four caps trips this pin.
    assert_eq!(MAX_ATOMISATION_DEPTH, 3);
    assert_eq!(
        MAX_ATOMISATION_DEPTH,
        crate::synthesis::MAX_SYNTHESIS_DEPTH,
        "atomisation cap must match synthesis cap"
    );
}

#[test]
fn atomisation_depth_guard_increments_and_decrements() {
    // Pre-entry depth is 0 on a fresh thread.
    assert_eq!(current_atomisation_depth(), 0);
    {
        let (d1, _g1) = enter_atomisation_pass();
        assert_eq!(d1, 1);
        assert_eq!(current_atomisation_depth(), 1);
        {
            let (d2, _g2) = enter_atomisation_pass();
            assert_eq!(d2, 2);
            assert_eq!(current_atomisation_depth(), 2);
            {
                let (d3, _g3) = enter_atomisation_pass();
                assert_eq!(d3, 3);
                {
                    // 4-th nesting trips the cap.
                    let (d4, _g4) = enter_atomisation_pass();
                    assert_eq!(d4, 4);
                    assert!(d4 > MAX_ATOMISATION_DEPTH, "depth=4 exceeds cap=3");
                }
                // Drop restores depth back to 3.
                assert_eq!(current_atomisation_depth(), 3);
            }
            assert_eq!(current_atomisation_depth(), 2);
        }
        assert_eq!(current_atomisation_depth(), 1);
    }
    assert_eq!(current_atomisation_depth(), 0);
}

// ---- Cluster-A COR-1 / COR-7 / COV-3 — compute_atom_span tests.

#[test]
fn compute_atom_span_paraphrase_fallback_returns_none() {
    // Atom text that the curator paraphrased — does not appear
    // verbatim in the parent body. Pre-fix the fallback was a
    // 32-char prefix search; the new contract returns `None`
    // gracefully so the substrate stamps `source_uri` without a
    // span. Critical: NO panic, even when the cursor was advanced
    // by a prior successful hit on the same body.
    let body = "The deployment manifest pins the image digest explicitly.";
    let mut cursor = 0_usize;
    let got = compute_atom_span(
        body,
        "Curator paraphrased this sentence entirely.",
        &mut cursor,
    );
    assert!(
        got.is_none(),
        "paraphrase miss must return None, got {got:?}"
    );
    // Cursor unchanged on miss.
    assert_eq!(cursor, 0);
}

#[test]
fn compute_atom_span_multibyte_utf8_stays_on_char_boundary() {
    // Multi-byte body covering Latin-with-diacritic (Café), CJK
    // (中文), and a 4-byte emoji (🦀). Pre-fix the cursor advance
    // (`start.saturating_add(1)`) split codepoints and the next
    // `source_body[*cursor..]` slice would panic. Post-fix the
    // cursor always lands on a valid char boundary.
    let body = "Café 中文 🦀 statement that follows the emoji.";
    let mut cursor = 0_usize;

    // First hit — the CJK substring.
    let span = compute_atom_span(body, "中文", &mut cursor)
        .expect("multi-byte needle should be found verbatim");
    // Span lies on char boundaries (Rust's str::find guarantees
    // this for verbatim matches; we re-assert as a regression pin).
    assert!(body.is_char_boundary(span.start));
    assert!(body.is_char_boundary(span.end));
    assert_eq!(&body[span.start..span.end], "中文");

    // Cursor must have advanced PAST `start` to the next char
    // boundary — never mid-codepoint.
    assert!(cursor > span.start);
    assert!(
        body.is_char_boundary(cursor),
        "cursor={cursor} mid-codepoint"
    );

    // Second hit — the emoji. Critical: this slice would have
    // panicked pre-fix because the cursor would have been
    // mid-codepoint at byte-offset start+1 of the CJK char.
    let span2 =
        compute_atom_span(body, "🦀", &mut cursor).expect("emoji needle should be found after CJK");
    assert!(body.is_char_boundary(span2.start));
    assert!(body.is_char_boundary(span2.end));
    assert_eq!(&body[span2.start..span2.end], "🦀");

    // Third hit — verify a verbatim ASCII sentence still works in
    // the same pass.
    let span3 = compute_atom_span(body, "statement that follows the emoji.", &mut cursor)
        .expect("ascii needle should still be found");
    assert_eq!(
        &body[span3.start..span3.end],
        "statement that follows the emoji."
    );
}

#[test]
fn compute_atom_span_cursor_clamps_to_body_length() {
    // Cursor sitting past EOL should NOT panic. The function falls
    // through to the whole-body search.
    let body = "short body";
    let mut cursor = 1_000_usize;
    let span = compute_atom_span(body, "body", &mut cursor).expect("fallback whole-body");
    assert_eq!(&body[span.start..span.end], "body");
}

#[test]
fn compute_atom_span_stale_cursor_realigns_to_boundary() {
    // A pathological caller passing a cursor mid-codepoint should
    // not panic; the function realigns DOWN to the prior boundary
    // before slicing. Regression pin for `floor_char_boundary`.
    let body = "Café statement";
    // The 'é' is the bytes `0xC3 0xA9` — byte offset 4 is the
    // start of `0xA9`, mid-codepoint.
    let mut cursor = 4_usize;
    // Should not panic.
    let _ = compute_atom_span(body, "statement", &mut cursor);
}

#[test]
fn floor_char_boundary_walks_back_to_codepoint_start() {
    let s = "Café 中文";
    // Boundary already valid.
    assert_eq!(floor_char_boundary(s, 0), 0);
    // Mid-codepoint (`é` starts at 3, occupies bytes 3..5).
    assert_eq!(floor_char_boundary(s, 4), 3);
    // Past EOL clamps to len.
    assert_eq!(floor_char_boundary(s, 9999), s.len());
}
