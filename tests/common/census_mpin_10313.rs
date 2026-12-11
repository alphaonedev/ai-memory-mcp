// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10313: every macro-form site (every form of [`census_macros::FORMS`]) has
//! an `M` pin over its statement and the brace group that statement opens, so
//! a body swap that keeps the form count changes a pin. The parity table is
//! read by this file and by the Python scanner test
//! (`scripts/ci/tests/test_census_rows_10286.py`); every expected form and
//! line in it is written by hand, and the digests below come from Python
//! hashlib over hand-written spans, never from a scanner.

use super::*;

/// The macro-form table: each row is a text and its `[form, line]` sites.
const MACRO_PARITY_10313: &str = include_str!("census_macro_parity_10313.json");
/// The number of rows of [`MACRO_PARITY_10313`].
const MACRO_PARITY_ROWS_10313: usize = 13;
/// The forms of [`census_macros::FORMS`], written out by hand.
const MACRO_FORMS_10313: [&str; 10] = [
    "$(..)::",
    "$m!",
    "$t::",
    "$t{",
    "<$t",
    "allow-redefined",
    "allow-renamed",
    "decl-macro",
    "hot-arg",
    "proc-macro",
];
/// A rowed `$t{` form and the same form with its body swapped.
const MAC_A: &str = "macro_rules! mk {\n    ($t:ident) => {\n        $t { a: 1 }\n    };\n}\n";
const MAC_B: &str =
    "macro_rules! mk {\n    ($t:ident) => {\n        $t { fork: true }\n    };\n}\n";
/// SHA-256 of `M` + `P1:$I1:tP1:{I1:aP1::N1:1P1:}`, cut to 32 hex digits.
const MAC_A_PIN: &str = "8de21d4a1ba9c767c331109b3014d9af";
/// SHA-256 of `M` + `P1:$I1:tP1:{I4:forkP1::I4:trueP1:}`, cut to 32 hex digits.
const MAC_B_PIN: &str = "78ae6d608deb19624fc89102b3c2764b";
/// What an `M` site of the `$t{` form says in a finding.
const MAC_WHAT: &str = "M pin of the macro form $t{";

fn hot_of(text: &str) -> (Vec<Lexed>, BTreeSet<String>) {
    let toks = lex(text);
    let hot = {
        let prep = Prep::new(&toks);
        let preps = std::slice::from_ref(&prep);
        census_pins::closure(preps, WATCHED)
            .into_iter()
            .chain(census_pins::closure(preps, census_pins::ENV_MOD_SEED))
            .chain(census_pins::closure(preps, census_pins::ENV_FN_SEED))
            .chain(census_macros::FORK_NAMES.iter().map(|s| (*s).to_string()))
            .collect()
    };
    (toks, hot)
}

#[test]
fn a_macro_form_swap_keeps_the_count_but_fails_the_pin_10313() {
    let rel = "src/mac.rs";
    let got = |text: &str| -> Vec<(usize, String, String)> {
        census_r4_tests::sites(text)
            .into_iter()
            .map(|s| (s.line, s.what, s.digest))
            .collect()
    };
    let a = got(MAC_A);
    let b = got(MAC_B);
    assert_eq!(
        a,
        vec![(3, MAC_WHAT.to_string(), MAC_A_PIN.to_string())],
        "the M site of the rowed form"
    );
    assert_eq!(
        b,
        vec![(3, MAC_WHAT.to_string(), MAC_B_PIN.to_string())],
        "the M site of the swapped form"
    );
    let row = [MAC_A_PIN];
    let b_sites = census_r4_tests::sites(MAC_B);
    assert_eq!(
        census_pins::site_findings(rel, &b_sites, Some(&row)),
        vec![format!(
            "{rel}: site 0 (line 3, {MAC_WHAT}) pins {MAC_B_PIN}, SITE_ROWS has {MAC_A_PIN}; an edit of a watched statement needs its row (#10286)"
        )]
    );
    let a_sites = census_r4_tests::sites(MAC_A);
    assert_eq!(
        census_pins::site_findings(rel, &a_sites, Some(&row)),
        Vec::<String>::new(),
        "the rowed form is clean"
    );
}

#[test]
fn macro_forms_match_the_parity_table_10313() {
    let rows: Vec<(String, Vec<(String, usize)>)> =
        serde_json::from_str(MACRO_PARITY_10313).expect("the #10313 table is a JSON list");
    assert_eq!(
        rows.len(),
        MACRO_PARITY_ROWS_10313,
        "rows of the #10313 table"
    );
    let mut seen = BTreeSet::new();
    for (text, want) in &rows {
        let (toks, hot) = hot_of(text);
        let prep = Prep::new(&toks);
        let have: Vec<(String, usize)> = census_macros::macro_forms(&prep, &hot)
            .into_iter()
            .map(|(f, line)| (f.to_string(), line))
            .collect();
        assert_eq!(&have, want, "fixture:\n{text}");
        seen.extend(want.iter().map(|(f, _)| f.clone()));
    }
    let forms: Vec<&str> = seen.iter().map(String::as_str).collect();
    assert_eq!(forms, MACRO_FORMS_10313, "the table holds every form");
    let mut rust: Vec<&str> = census_macros::FORMS.iter().map(|(f, _)| *f).collect();
    rust.sort_unstable();
    assert_eq!(rust, MACRO_FORMS_10313, "FORMS is the hand-written list");
}

/// Every M site of a table row pins its statement with the brace group: the
/// sites are the macro forms, one M pin per form, in token order.
#[test]
fn every_macro_form_has_an_m_pin_10313() {
    let rows: Vec<(String, Vec<(String, usize)>)> =
        serde_json::from_str(MACRO_PARITY_10313).expect("the #10313 table is a JSON list");
    for (text, want) in &rows {
        let have: Vec<(String, usize)> = census_r4_tests::sites(text)
            .into_iter()
            .filter_map(|s| {
                s.what
                    .strip_prefix("M pin of the macro form ")
                    .map(|f| (f.to_string(), s.line))
            })
            .collect();
        assert_eq!(&have, want, "fixture:\n{text}");
    }
}

/// The census's hot set adds the proptest runner family to the watched names;
/// the sites of a file add none, because the family is part of the seed.
#[test]
fn the_runner_family_is_part_of_the_watched_seed_10313() {
    let missing: Vec<&str> = RUNNER_FAMILY
        .iter()
        .copied()
        .filter(|n| !WATCHED.contains(n))
        .collect();
    assert_eq!(missing, Vec::<&str>::new());
}
