// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8350 regression test for NUL-separated docs census listing (extracted to a
//! `*_tests.rs` submodule so fixture writes stay outside the `#8950`
//! production raw-write census on `src/encryption/mod.rs`).

use super::*;

#[test]
fn docs_census_audits_quoted_non_ascii_paths_8350() {
    let repo = tempfile::tempdir().expect("tempdir");
    assert!(docs_census_git_init(repo.path()), "git is required");
    // Pin quoting in this fixture without changing the caller's git config.
    let config = repo.path().join(".git/config");
    let mut settings = std::fs::read_to_string(&config).expect("fixture config");
    settings.push_str("\n[core]\nquotePath = true\n");
    std::fs::write(config, settings).expect("pin fixture quoting");
    let bytes = CRYPTO_ERASABLE_ENVELOPE_VERSIONS
        .iter()
        .map(|version| format!("0x{version:02x}"))
        .collect::<Vec<_>>()
        .join(", ");
    let doc = repo.path().join(DOCS_CENSUS_ERASE_DOC);
    std::fs::create_dir_all(doc.parent().expect("doc parent")).expect("mkdir docs");
    std::fs::write(doc, format!("crypto-erase: {bytes}")).expect("complete erase doc");
    let rel = "docs/caf\u{e9}-note.md";
    std::fs::write(
        repo.path().join(rel),
        "Only 0x03 envelopes are crypto-erasable.",
    )
    .expect("incomplete erase doc");
    let add = docs_census_git(repo.path(), &["add", "docs"]).expect("git add");
    assert!(add.status.success(), "git add failed");
    let found = docs_census_8315_with(repo.path(), true).expect("census must run");
    assert!(
        found.census.iter().any(|path| path == rel),
        "quoted doc was skipped"
    );
    assert!(
        found
            .failures
            .iter()
            .any(|failure| failure.starts_with(rel)),
        "the quoted doc must fail the erase check"
    );
}
