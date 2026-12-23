// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::store_err::{REDACTED_PATH_SENTINEL, REDACTED_URL_SENTINEL, sanitize_store_err_message};

#[test]
fn sanitize_redacts_postgres_url() {
    let leak = "connection failed for postgres://admin:hunter2@db.internal:5432/ai_memory";
    let clean = sanitize_store_err_message(leak);
    assert!(
        !clean.contains("postgres://"),
        "sanitize_store_err_message must strip the postgres:// scheme"
    );
    assert!(
        !clean.contains("hunter2"),
        "sanitize_store_err_message must strip the userinfo password"
    );
    assert!(
        !clean.contains("db.internal"),
        "sanitize_store_err_message must strip the URL host"
    );
    assert!(
        clean.contains(REDACTED_URL_SENTINEL),
        "missing sentinel: {clean}"
    );
}

#[test]
fn sanitize_redacts_filesystem_path() {
    let leak = "open /var/lib/postgresql/data/global/pg_control failed";
    let clean = sanitize_store_err_message(leak);
    assert!(
        !clean.contains("/var/lib"),
        "sanitize_store_err_message must strip the filesystem path"
    );
    assert!(
        clean.contains(REDACTED_PATH_SENTINEL),
        "missing sentinel: {clean}"
    );
}

#[test]
fn sanitize_passes_through_clean_diagnostics() {
    let clean_input = "memory not found: abc-123";
    let out = sanitize_store_err_message(clean_input);
    assert_eq!(out, clean_input);
}

#[test]
fn sanitize_handles_multiple_leaks() {
    let leak = "sqlx error at postgres://u:p@h/db touching /etc/secret/key";
    let clean = sanitize_store_err_message(leak);
    assert!(!clean.contains("postgres://"));
    assert!(!clean.contains("/etc/secret"));
    assert!(clean.contains(REDACTED_URL_SENTINEL));
    assert!(clean.contains(REDACTED_PATH_SENTINEL));
}

#[test]
fn sanitize_preserves_relative_paths() {
    // A literal "/" surrounded by digits ("1/2") must NOT be
    // treated as a path. Regression test for the boundary check.
    let raw = "ratio 1/2 over 3/4";
    let out = sanitize_store_err_message(raw);
    assert_eq!(out, raw, "fraction-like content must not be redacted");
}

#[test]
fn sanitize_handles_unicode_in_clean_message() {
    let raw = "memory not found: \u{1F4DD}-id-with-emoji";
    let out = sanitize_store_err_message(raw);
    assert!(out.contains(crate::errors::msg::MEMORY_NOT_FOUND));
}

#[test]
fn sanitize_redacts_url_at_start_of_message() {
    let leak = "postgres://u:p@h/db is unreachable";
    let clean = sanitize_store_err_message(leak);
    assert!(clean.starts_with(REDACTED_URL_SENTINEL));
}

// #1896 — regression: the pass-through branch must preserve
// multibyte UTF-8 VERBATIM. Pre-fix `out.push(bytes[i] as char)`
// reinterpreted each byte >= 0x80 as a Latin-1 scalar and re-encoded
// it, mangling every non-ASCII character (mojibake). A clean message
// with no URL/path leak must round-trip byte-identically.
#[test]
fn sanitize_preserves_non_ascii_verbatim() {
    // Accented Latin, CJK, and an emoji — all multibyte in UTF-8.
    let raw = "conflict on title 'café \u{6771}\u{4EAC} \u{1F4DD}' in namespace café";
    let out = sanitize_store_err_message(raw);
    assert_eq!(
        out, raw,
        "non-ASCII content must survive the sanitizer unchanged (no mojibake)"
    );
}

// #1896 — non-ASCII interleaved with a real leak: the URL is still
// redacted, and the non-ASCII pass-through runs on either side stay
// intact (no corruption of the user-controlled title text).
#[test]
fn sanitize_redacts_url_but_keeps_surrounding_non_ascii() {
    let leak = "title 'café' failed: postgres://u:p@h/db then résumé \u{4EAC}";
    let clean = sanitize_store_err_message(leak);
    assert!(
        !clean.contains("postgres://"),
        "sanitize_store_err_message must strip the URL between the non-ASCII runs"
    );
    assert!(
        clean.contains(REDACTED_URL_SENTINEL),
        "no sentinel: {clean}"
    );
    assert!(clean.contains("café"), "leading non-ascii mangled: {clean}");
    assert!(
        clean.contains("résumé \u{4EAC}"),
        "trailing non-ascii mangled: {clean}"
    );
}
