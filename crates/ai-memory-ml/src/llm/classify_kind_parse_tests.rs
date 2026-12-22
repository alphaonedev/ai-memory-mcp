// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `parse_classified_kind`, extracted from `src/llm.rs`
//! for QUAL-10 module size headroom (behaviour-neutral).

use super::parse_classified_kind;
use crate::models::MemoryKind;

#[test]
fn bare_kind_word_parses() {
    assert_eq!(
        parse_classified_kind("decision"),
        Some(MemoryKind::Decision)
    );
    assert_eq!(
        parse_classified_kind("observation"),
        Some(MemoryKind::Observation)
    );
    assert_eq!(parse_classified_kind("claim"), Some(MemoryKind::Claim));
    assert_eq!(parse_classified_kind("event"), Some(MemoryKind::Event));
}

#[test]
fn case_and_punctuation_tolerant() {
    assert_eq!(
        parse_classified_kind("Decision."),
        Some(MemoryKind::Decision)
    );
    assert_eq!(parse_classified_kind("  CLAIM\n"), Some(MemoryKind::Claim));
}

#[test]
fn chatty_reply_resolves_first_kind_token() {
    assert_eq!(
        parse_classified_kind("This is a decision the author made."),
        Some(MemoryKind::Decision)
    );
}

#[test]
fn unrecognized_output_abstains() {
    assert_eq!(parse_classified_kind("dunno"), None);
    assert_eq!(parse_classified_kind(""), None);
    assert_eq!(parse_classified_kind("42!!"), None);
}
