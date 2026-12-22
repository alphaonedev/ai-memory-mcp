// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure grammar, posture-parsing, and doc-vs-SSOT parity tests for
//! [`super`].

use super::*;

#[test]
fn is_truthy_and_is_falsy_are_the_one_house_grammar_3200() {
    // #3200 — the ONE house truthy/falsy grammar: `1`/`true`/`yes`/`on`
    // (trimmed, case-insensitive) is truthy; `0`/`false`/`no`/`off` is falsy;
    // everything else is NEITHER. The narrow 2-term copies that silently
    // dropped `yes`/`on` (e.g. `AI_MEMORY_REQUIRE_TLS=yes` was inert) are gone
    // (pinned by scripts/check-truthy-grammar.sh).
    for t in [
        "1", "true", "TRUE", "TrUe", "yes", "YES", "on", "ON", " on ", "\tyes\n", "  1  ",
    ] {
        assert!(is_truthy(t), "must be truthy: {t:?}");
        assert!(!is_falsy(t), "must not be falsy: {t:?}");
    }
    for f in [
        "0", "false", "FALSE", "no", "NO", "off", "OFF", " off ", "  0  ",
    ] {
        assert!(is_falsy(f), "must be falsy: {f:?}");
        assert!(!is_truthy(f), "must not be truthy: {f:?}");
    }
    for n in [
        "", "   ", "2", "banana", "tru", "ye", "onn", "enabled", "disabled",
    ] {
        assert!(!is_truthy(n), "must not be truthy: {n:?}");
        assert!(!is_falsy(n), "must not be falsy: {n:?}");
    }
}

#[test]
fn parse_accepts_known_tokens_rejects_typos() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_doc_ssot::parse_accepts_known_tokens_rejects_typos",
    ) {
        return;
    }
    assert_eq!(
        SecurityPosture::parse("").unwrap(),
        SecurityPosture::Standard
    );
    assert_eq!(
        SecurityPosture::parse("standard").unwrap(),
        SecurityPosture::Standard
    );
    assert_eq!(
        SecurityPosture::parse("ASI-HARD").unwrap(),
        SecurityPosture::AsiHard
    );
    assert_eq!(
        SecurityPosture::parse("asi_hard").unwrap(),
        SecurityPosture::AsiHard
    );
    assert!(SecurityPosture::parse("asi-hardx").is_err());
}

/// The env-knob names listed in this module's own `## Pinned knobs`
/// markdown table, in table order.
///
/// Parsed out of this file's SOURCE rather than a hand-maintained copy, so
/// the assertion below cannot drift from the table it is checking.
/// `include_str!` embeds the file at compile time and cargo tracks it as a
/// build input, so editing a row re-runs this test.
fn documented_pinned_knob_names() -> Vec<&'static str> {
    const SRC: &str = include_str!("../security_profile.rs");
    SRC.lines()
        .filter_map(|line| {
            // A table DATA row is ``//! | `AI_MEMORY_X` | ... |``. The
            // header (`| Env knob | ...`) and the `|---|---|---|`
            // separator have no backticked first cell, so they drop out
            // here. Deliberately NOT filtered on an `AI_MEMORY_` prefix: a
            // typo'd row must surface as set-difference drift, not be
            // silently skipped.
            let rest = line.strip_prefix("//! |")?.trim_start();
            let (name, _) = rest.strip_prefix('`')?.split_once('`')?;
            Some(name)
        })
        .collect()
}

#[test]
fn pinned_knobs_doc_table_matches_the_knobs_ssot_exactly() {
    // #3113 — the DURABLE fix for the drift this branch found by hand: the
    // `## Pinned knobs` table had silently fallen TWO rows behind `KNOBS`
    // (missing FED_REQUIRE_TRANSITION_SIG + FED_REQUIRE_CHECKPOINT_SIG),
    // and nothing failed. A count-only check would not have caught it
    // either, because the count lives in prose that drifted with it. This
    // asserts SET EQUALITY in BOTH directions, so a knob added to `KNOBS`
    // without a row — or a row for a knob that is not actually pinned,
    // which is the more dangerous direction (the docs would advertise a
    // hardening guarantee the binary does not enforce) — fails here.
    use std::collections::BTreeSet;

    let rows = documented_pinned_knob_names();
    let documented: BTreeSet<&str> = rows.iter().copied().collect();
    let actual: BTreeSet<&str> = KNOBS.iter().map(|k| k.env).collect();

    // A name listed twice would let the sets match while the table
    // over-states the pinned set.
    assert_eq!(
        rows.len(),
        documented.len(),
        "duplicate row in the `## Pinned knobs` table: {rows:?}"
    );

    let undocumented: Vec<&str> = actual.difference(&documented).copied().collect();
    assert!(
        undocumented.is_empty(),
        "pinned by KNOBS but MISSING a `## Pinned knobs` table row: {undocumented:?} \
         — add the row in the same commit that adds the knob"
    );

    let phantom: Vec<&str> = documented.difference(&actual).copied().collect();
    assert!(
        phantom.is_empty(),
        "documented as pinned but ABSENT from KNOBS: {phantom:?} — the docs would \
         advertise a hardening guarantee the binary does not enforce"
    );

    // Implied by set equality, but pins the NUMBER the module docstrings,
    // `docs/deploy/asi-hard.env` and the cert doc quote.
    assert_eq!(documented.len(), KNOBS.len());
}

/// The env-knob names in `PERFORMANCE.md`'s `## Hardened \`asi-hard\`
/// security posture` "Pinned knobs" table, in table order.
///
/// SECTION-SCOPED deliberately. `PERFORMANCE.md` carries OTHER tables
/// whose first cell is a backticked `AI_MEMORY_*` name (the read-path
/// degrade-budget table a few sections up), so a whole-file scan would
/// fold those in and report phantom drift against `KNOBS`. The parse
/// starts at this section's heading and stops at the next `## ` heading.
///
/// FAILS CLOSED in both no-data directions: a missing heading panics and
/// an empty row set panics, rather than yielding an empty set. An empty
/// set would make the set-equality assertion below silently VACUOUS the
/// moment the section is renamed or the table reformatted — which is
/// exactly the "reports success while doing nothing" shape this change
/// exists to remove, and it would be indistinguishable from a pass.
fn performance_md_pinned_knob_names() -> Vec<&'static str> {
    const SRC: &str = include_str!(concat!(env!("AI_MEMORY_WORKSPACE_ROOT"), "/PERFORMANCE.md"));
    const HEADING: &str = "## Hardened `asi-hard` security posture";

    let Some(start) = SRC.lines().position(|l| l.starts_with(HEADING)) else {
        panic!(
            "PERFORMANCE.md has no `{HEADING}` section — the pinned-knob table \
             cannot be located, so this gate would be vacuous"
        )
    };

    let rows: Vec<&'static str> = SRC
        .lines()
        .skip(start + 1)
        .take_while(|l| !l.starts_with("## "))
        .filter_map(|line| {
            // A DATA row is ``| `AI_MEMORY_X` | ... |``. The header
            // (`| Env knob | ...`) has no backticked first cell and the
            // `|---|---|` separator has no space after the pipe, so both
            // drop out here. Deliberately NOT filtered on an
            // `AI_MEMORY_` prefix: a typo'd row must surface as
            // set-difference drift, not be silently skipped.
            let rest = line.strip_prefix("| ")?;
            let (name, _) = rest.strip_prefix('`')?.split_once('`')?;
            Some(name)
        })
        .collect();

    assert!(
        !rows.is_empty(),
        "the `{HEADING}` section carries no `| `ENV` |` table rows — refusing \
         to report a vacuous pass"
    );
    rows
}

#[test]
fn performance_md_pinned_knobs_table_matches_the_knobs_ssot_exactly() {
    // #3113 — the SECOND documented pinned-knob table, pinned the same way
    // as the module doc table above. `PERFORMANCE.md`'s §"Hardened
    // `asi-hard` security posture" table is what ARCHITECTURE_REFERENCE.md env row #130
    // sends an operator to by name, and it had fallen SEVEN rows behind
    // `KNOBS` (no row for the four #3033 outer-transport gates, neither
    // PERMISSIVE-shaped pin, nor the #3113 schema-integrity pin) with
    // nothing failing — a procurement-facing document describing a WEAKER
    // hardened posture than the binary actually enforces.
    use std::collections::BTreeSet;

    let rows = performance_md_pinned_knob_names();
    let documented: BTreeSet<&str> = rows.iter().copied().collect();
    let actual: BTreeSet<&str> = KNOBS.iter().map(|k| k.env).collect();

    // A name listed twice would let the sets match while the table
    // over-states the pinned set.
    assert_eq!(
        rows.len(),
        documented.len(),
        "duplicate row in the PERFORMANCE.md pinned-knobs table: {rows:?}"
    );

    let undocumented: Vec<&str> = actual.difference(&documented).copied().collect();
    assert!(
        undocumented.is_empty(),
        "pinned by KNOBS but MISSING a PERFORMANCE.md pinned-knobs row: \
         {undocumented:?} — add the row in the same commit that adds the knob"
    );

    let phantom: Vec<&str> = documented.difference(&actual).copied().collect();
    assert!(
        phantom.is_empty(),
        "documented in PERFORMANCE.md as pinned but ABSENT from KNOBS: \
         {phantom:?} — the docs would advertise a hardening guarantee the \
         binary does not enforce"
    );

    assert_eq!(documented.len(), PINNED_KNOB_COUNT);
}

#[test]
fn asi_hard_pins_documented_set() {
    if crate::config::run_env_isolated_child_or_spawn(
        "security_profile::tests_doc_ssot::asi_hard_pins_documented_set",
    ) {
        return;
    }
    // The pinned set must match the documented count so the module
    // docs table and the KNOBS SSOT cannot silently drift. Asserting
    // against [`PINNED_KNOB_COUNT`] rather than a literal is deliberate:
    // the literal was the ONE place the count had to be hand-bumped, and
    // a hand-bumped number is exactly what drifted (#3113). The pin is
    // not weakened by dropping it — the count is enforced against the
    // module doc TABLE on the next line, against the table by SET
    // equality in `pinned_knobs_doc_table_matches_the_knobs_ssot_exactly`,
    // and against every PROSE site by the ASI_HARD_PINNED_KNOB_COUNT rule
    // in `scripts/check-docs-vs-ssot.sh`.
    let pins = pinned_knobs();
    assert_eq!(
        pins.len(),
        PINNED_KNOB_COUNT,
        "pinned_knobs() must enumerate every KNOBS entry, unfiltered"
    );
    assert_eq!(
        documented_pinned_knob_names().len(),
        PINNED_KNOB_COUNT,
        "the `## Pinned knobs` module doc table must carry one row per KNOBS entry"
    );
    // Every pin's env name is non-empty and the durability pin is FULL.
    assert!(pins.iter().all(|(e, _)| !e.is_empty()));
    assert!(pins.iter().any(|(e, v)| *e
        == crate::models::security_floor_flags::ENV_DB_SYNCHRONOUS
        && *v == "FULL"));
    // #2448 — the hardened posture pins a NETWORK access-control knob:
    // outbound federation TLS must verify the peer's SERVER cert. Before
    // #2448 the pinned set was 100% crypto/attestation/durability, so an
    // `asi-hard` deployment could still run `ai-memory sync-daemon
    // --insecure-skip-server-verify` and push plaintext memory content to
    // an unauthenticated server.
    assert!(
        pins.iter()
            .any(|(e, v)| *e == crate::tls::FED_REQUIRE_SERVER_VERIFY_ENV && *v == "1"),
        "asi-hard must pin outbound server-cert verification (#2448)"
    );
    // #3113 — the first SCHEMA-INTEGRITY pin. The migration ladder's
    // existence-probe arms fail OPEN: a populated database that lost a
    // core relation stamps the tip anyway, with the integrity controls
    // that stamp implies never applied. A certified deployment must
    // REFUSE that stamp, not merely warn about it.
    assert!(
        pins.iter()
            .any(|(e, v)| *e == crate::config::ENV_MIGRATION_REQUIRE_CORE_TABLES && *v == "1"),
        "asi-hard must pin the migration core-relation gate (#3113)"
    );
    // #2477 — the SECOND network access-control pin, and the second
    // PERMISSIVE one (hard floor = the hatch is NOT in force). Without
    // it, `docs/deploy/asi-hard.env` verbatim still permitted
    // `--quorum-peers http://peer:9077`, replicating memory CONTENT in
    // the clear — strictly weaker than the accept-any-cert case #2448
    // closed one door over.
    assert!(
        pins.iter()
            .any(|(e, v)| *e == crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV && v.is_empty()),
        "asi-hard must pin the plaintext-peer hatch OFF (#2477)"
    );
    // #3168 — three residual #3033 knobs. Certified deployments already
    // refuse them via enterprise_federation_posture; plain asi-hard is
    // the hole. PERMISSIONS_MODE pins to enforce (not a naive truthy
    // floor — only the live token `enforce` meets it). The
    // GOVERNANCE_FAIL_OPEN hatch pins CLOSED (hard_value empty).
    // REQUIRE_POLICY_CURRENT pins ON via the live default-ON grammar
    // (the live name is `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT`).
    assert!(
        pins.iter()
            .any(|(e, v)| *e == crate::config::AppConfig::ENV_PERMISSIONS_MODE && *v == "enforce"),
        "asi-hard must pin AI_MEMORY_PERMISSIONS_MODE to enforce (#3168)"
    );
    assert!(
        pins.iter().any(|(e, v)| *e
            == crate::models::security_floor_flags::ENV_GOVERNANCE_FAIL_OPEN
            && v.is_empty()),
        "asi-hard must pin the governance fail-OPEN hatch OFF (#3168)"
    );
    assert!(
        pins.iter().any(|(e, v)| {
            *e == crate::models::security_floor_flags::REQUIRE_POLICY_CURRENT_ENV && *v == "1"
        }),
        "asi-hard must pin AI_MEMORY_FED_REQUIRE_POLICY_CURRENT ON (#3168)"
    );
    // #3201 — unenrolled-peer hatch of the already-pinned
    // REQUIRE_PEER_ENROLLMENT, and cert↔peer-id binding Enforce.
    assert!(
        pins.iter().any(|(e, v)| {
            *e == crate::models::security_floor_flags::ALLOW_UNENROLLED_PEERS_ENV && v.is_empty()
        }),
        "asi-hard must pin the unenrolled-peer hatch OFF (#3201)"
    );
    assert!(
        pins.iter()
            .any(|(e, v)| *e == crate::tls::FED_CERT_PEER_BINDING_ENV && *v == "enforce"),
        "asi-hard must pin AI_MEMORY_FED_CERT_PEER_BINDING to enforce (#3201)"
    );
    // #3033 — the FOUR OUTER federation-transport gates are pinned ON, so
    // the "no-disable" contract covers the outermost network
    // access-control gates (per-message sig + nonce, enrolled-peer
    // identity, inbound-write namespace confinement), not only the inner
    // per-object attestation. Before #3033 an `asi-hard` deployment could
    // still set e.g. `AI_MEMORY_FED_REQUIRE_SIG=0` and accept UNSIGNED
    // inbound federation requests while advertising the no-disable posture.
    for env in [
        crate::models::security_floor_flags::REQUIRE_SIG_ENV,
        crate::models::security_floor_flags::REQUIRE_NONCE_ENV,
        crate::models::security_floor_flags::REQUIRE_PEER_ENROLLMENT_ENV,
        crate::models::security_floor_flags::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
    ] {
        assert!(
            pins.iter().any(|(e, v)| *e == env && *v == "1"),
            "asi-hard must pin the outer-transport gate {env} ON (#3033)"
        );
    }
}
