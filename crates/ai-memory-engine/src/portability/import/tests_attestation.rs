// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pre-ship 3x7 attestation, signature, pubkey-strip, validation, and dangling-link tests.

use super::pipeline::import_full_envelope;
use super::test_support::{fresh_conn, memory_fixture, opts_default, opts_trusted};
use crate::portability::emit::build_full_envelope;
use rusqlite::Connection;

// -----------------------------------------------------------------
// Pre-ship 3x7 battery — HIGH-1 (wire attestation never trusted) +
// HIGH-2 (L1-parity input validation). Each ★ test FAILS on the
// pre-fix code (verbatim wire attest_level / zero validation).
// -----------------------------------------------------------------

/// ★ HIGH-1: a bundle asserting `attest_level=agent_attested` for an
/// author with NO destination-enrolled key must land `claimed` — the
/// wire value is NEVER trusted. Fails pre-fix (the wire metadata
/// persisted verbatim, so `row_is_agent_attested` believed it).
#[test]
fn forged_wire_attest_level_lands_claimed_preship_3x7() {
    use crate::models::field_names;
    let src = fresh_conn("attest-wire-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    let mut mem = memory_fixture("mem-wire-attest-3x7", "forged attestation", "mallory");
    mem.metadata.as_object_mut().unwrap().insert(
        field_names::ATTEST_LEVEL.to_string(),
        serde_json::json!("agent_attested"),
    );
    env.memories.push(mem);

    // Trusted posture (identity preserved): still re-derived, not copied.
    let dst = fresh_conn("attest-wire-dst-");
    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
    assert_eq!(report.memories, 1);
    assert_eq!(report.attestation_downgraded, 1, "the downgrade is counted");
    let got = crate::storage::get(&dst, "mem-wire-attest-3x7")
        .expect("get")
        .expect("row landed");
    assert_eq!(
        got.metadata
            .get(field_names::ATTEST_LEVEL)
            .and_then(|v| v.as_str()),
        Some("claimed"),
        "wire agent_attested MUST land claimed when the destination cannot verify"
    );

    // Default restamp posture: re-attributed → claimed as well.
    let dst2 = fresh_conn("attest-wire-dst2-");
    let report2 = import_full_envelope(&dst2, &env, &opts_default()).expect("import");
    assert_eq!(report2.attestation_downgraded, 1);
    let got2 = crate::storage::get(&dst2, "mem-wire-attest-3x7")
        .expect("get")
        .expect("row landed");
    assert_eq!(
        got2.metadata
            .get(field_names::ATTEST_LEVEL)
            .and_then(|v| v.as_str()),
        Some("claimed"),
        "restamped rows can never carry the wire attestation"
    );
}

/// ★ HIGH-1: a presented `write_signature` that FAILS verification
/// against the destination-enrolled author key SKIPS the row (never
/// downgraded to claimed — the #1464 invariant). Fails pre-fix (the
/// forged signature persisted verbatim with the wire attest_level).
#[test]
fn forged_write_signature_is_skipped_preship_3x7() {
    use crate::models::field_names;
    use base64::Engine as _;
    let dst = fresh_conn("attest-forged-dst-");
    crate::storage::register_agent(&dst, "ai:author-3x7", "ai:generic", &[]).expect("register");
    let kp = crate::identity::keypair::generate("ai:author-3x7").expect("keygen");
    crate::storage::bind_agent_pubkey_with_keypair(&dst, "ai:author-3x7", &kp).expect("bind");

    let src = fresh_conn("attest-forged-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    let mut mem = memory_fixture("mem-forged-sig-3x7", "forged signature", "ai:author-3x7");
    let obj = mem.metadata.as_object_mut().unwrap();
    obj.insert(
        field_names::ATTEST_LEVEL.to_string(),
        serde_json::json!("agent_attested"),
    );
    obj.insert(
        field_names::WRITE_SIGNATURE.to_string(),
        serde_json::json!(
            base64::engine::general_purpose::STANDARD.encode([0xAB_u8; 64].as_slice())
        ),
    );
    env.memories.push(mem);

    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
    assert_eq!(report.forged_signature_skipped, 1, "the skip is counted");
    assert_eq!(report.memories, 0, "the forged row did NOT land");
    assert!(
        crate::storage::get(&dst, "mem-forged-sig-3x7")
            .expect("get")
            .is_none(),
        "a presented-but-forged signature must skip the row, never launder to claimed"
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("mem-forged-sig-3x7")),
        "a WARN names the skipped row, got: {:?}",
        report.warnings
    );
}

#[test]
fn malformed_presented_write_signatures_are_skipped_2264() {
    use crate::models::field_names;
    use base64::Engine as _;

    let malformed = [
        ("invalid-base64", serde_json::json!("%%%not-base64%%%")),
        ("non-string", serde_json::json!({"bytes": [1, 2, 3]})),
        ("empty", serde_json::json!("")),
        (
            "one-byte",
            serde_json::json!(base64::engine::general_purpose::STANDARD.encode([0_u8; 1])),
        ),
        (
            "63-bytes",
            serde_json::json!(base64::engine::general_purpose::STANDARD.encode([0_u8; 63])),
        ),
        (
            "65-bytes",
            serde_json::json!(base64::engine::general_purpose::STANDARD.encode([0_u8; 65])),
        ),
    ];
    for (case, wire_value) in malformed {
        let src = fresh_conn(&format!("attest-malformed-src-{case}-"));
        let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
        let id = format!("mem-malformed-sig-{case}");
        let mut mem = memory_fixture(&id, "malformed signature", "ai:author-3x7");
        mem.metadata
            .as_object_mut()
            .unwrap()
            .insert(field_names::WRITE_SIGNATURE.to_string(), wire_value);
        env.memories.push(mem);

        let dst = fresh_conn(&format!("attest-malformed-dst-{case}-"));
        let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
        assert_eq!(report.forged_signature_skipped, 1, "case={case}");
        assert_eq!(report.memories, 0, "case={case}");
        assert!(
            crate::storage::get(&dst, &id).unwrap().is_none(),
            "case={case}"
        );
        assert!(
            report.warnings.iter().any(|warning| warning.contains(&id)),
            "case={case}; warnings={:?}",
            report.warnings
        );
    }
}

#[test]
fn restamping_removes_signature_bound_to_original_agent_2264() {
    use crate::models::field_names;
    use base64::Engine as _;

    let original_agent = "ai:original-signer-2264";
    let kp = crate::identity::keypair::generate(original_agent).expect("keygen");
    let mut mem = memory_fixture("mem-restamped-sig-2264", "signed row", original_agent);
    let signature = crate::identity::attest::sign_memory_write(&kp, &mem, original_agent)
        .expect("sign original attribution");
    mem.metadata.as_object_mut().unwrap().insert(
        field_names::WRITE_SIGNATURE.to_string(),
        serde_json::json!(base64::engine::general_purpose::STANDARD.encode(signature)),
    );
    let src = fresh_conn("attest-restamp-src-2264-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.memories.push(mem);

    let dst = fresh_conn("attest-restamp-dst-2264-");
    crate::storage::register_agent(&dst, original_agent, "ai:generic", &[])
        .expect("register original signer");
    crate::storage::bind_agent_pubkey_with_keypair(&dst, original_agent, &kp)
        .expect("bind original key");
    let report = import_full_envelope(&dst, &env, &opts_default()).expect("import");
    assert_eq!(report.memories, 1);

    let got = crate::storage::get(&dst, "mem-restamped-sig-2264")
        .unwrap()
        .expect("row landed claimed");
    assert_eq!(
        got.metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str),
        Some("importer")
    );
    assert_eq!(
        got.metadata
            .get(field_names::ATTEST_LEVEL)
            .and_then(serde_json::Value::as_str),
        Some("claimed")
    );
    assert!(
        got.metadata.get(field_names::WRITE_SIGNATURE).is_none(),
        "a signature bound to the original attribution must not survive restamping"
    );
}

/// HIGH-1 positive control: a VALID `write_signature` against the
/// destination-enrolled author key upgrades to `agent_attested` — the
/// re-derivation never falsely downgrades a legitimate attestation.
#[test]
fn valid_write_signature_verifies_agent_attested_preship_3x7() {
    use crate::models::field_names;
    use base64::Engine as _;
    let dst = fresh_conn("attest-ok-dst-");
    crate::storage::register_agent(&dst, "ai:signer-3x7", "ai:generic", &[]).expect("register");
    let kp = crate::identity::keypair::generate("ai:signer-3x7").expect("keygen");
    crate::storage::bind_agent_pubkey_with_keypair(&dst, "ai:signer-3x7", &kp).expect("bind");

    let mut mem = memory_fixture("mem-valid-sig-3x7", "signed row", "ai:signer-3x7");
    let bound_at = crate::storage::agent_pubkey_versions(&dst, "ai:signer-3x7")
        .expect("history")
        .pop()
        .expect("bound key version")
        .bound_at;
    let signed_at = crate::identity::attest::canonicalize_attested_created_at(&bound_at)
        .expect("history timestamp canonicalizes for a signed write");
    mem.created_at.clone_from(&signed_at);
    mem.updated_at = signed_at;
    let sig = crate::identity::attest::sign_memory_write(&kp, &mem, "ai:signer-3x7").expect("sign");
    mem.metadata.as_object_mut().unwrap().insert(
        field_names::WRITE_SIGNATURE.to_string(),
        serde_json::json!(base64::engine::general_purpose::STANDARD.encode(&sig)),
    );
    let src = fresh_conn("attest-ok-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    env.memories.push(mem);

    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
    assert_eq!(report.memories, 1);
    assert_eq!(report.forged_signature_skipped, 0);
    assert_eq!(report.attestation_downgraded, 0);
    let got = crate::storage::get(&dst, "mem-valid-sig-3x7")
        .expect("get")
        .expect("row landed");
    assert_eq!(
        got.metadata
            .get(field_names::ATTEST_LEVEL)
            .and_then(|v| v.as_str()),
        Some("agent_attested"),
        "a destination-verified signature earns agent_attested"
    );
}

/// ★ HIGH-1 (identity-key surface): under the default restamp posture a
/// wire `metadata.agent_pubkey` claim is STRIPPED so an unauthenticated
/// bundle can never seed the destination's enrolled-key lookup
/// (`db::agent_pubkey` reads the flat metadata key off `_agents` rows).
#[test]
fn wire_agent_pubkey_is_stripped_by_default_preship_3x7() {
    use crate::models::field_names;
    let src = fresh_conn("pubkey-strip-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    let mut mem = memory_fixture("mem-pubkey-3x7", "identity plant", "mallory");
    mem.metadata.as_object_mut().unwrap().insert(
        field_names::AGENT_PUBKEY.to_string(),
        serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    env.memories.push(mem);

    let dst = fresh_conn("pubkey-strip-dst-");
    import_full_envelope(&dst, &env, &opts_default()).expect("import");
    let got = crate::storage::get(&dst, "mem-pubkey-3x7")
        .expect("get")
        .expect("row landed");
    assert!(
        got.metadata.get(field_names::AGENT_PUBKEY).is_none(),
        "the wire identity-key claim must be stripped under restamp, got: {}",
        got.metadata
    );
}

#[test]
fn trust_source_cannot_bootstrap_agent_pubkey_and_reports_strip_3464() {
    use crate::models::field_names;
    let src = fresh_conn("pubkey-trusted-strip-src-3464");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    let agent = "ai:trusted-import-cannot-bind-3464";
    let fake_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let mut mem = memory_fixture("mem-trusted-pubkey-3464", "identity plant", agent);
    mem.namespace = crate::models::AGENTS_NAMESPACE.to_string();
    mem.title = crate::models::agent_registration_title(agent);
    mem.metadata = serde_json::json!({
        "agent_id": agent,
        (field_names::AGENT_PUBKEY): fake_key,
        (field_names::PUBKEY_BOUND_AT): "2026-07-14T00:00:00Z",
    });
    mem.content = serde_json::to_string(&mem.metadata).expect("registration mirror");
    env.memories.push(mem);

    let dst = fresh_conn("pubkey-trusted-strip-dst-3464");
    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("trusted import");
    assert_eq!(report.memories, 1);
    assert_eq!(report.pubkey_bindings_stripped, 1);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("agent_pubkey binding stripped"))
    );
    assert_eq!(
        crate::storage::agent_pubkey(&dst, agent).expect("flat key"),
        None,
        "operator trust must not substitute for target-agent possession"
    );
    assert!(
        crate::storage::agent_pubkey_versions(&dst, agent)
            .expect("history")
            .is_empty(),
        "a generic import must not mint an authoritative history row"
    );
    let got = crate::storage::get(&dst, "mem-trusted-pubkey-3464")
        .expect("get")
        .expect("registration landed without binding");
    assert!(got.metadata.get(field_names::AGENT_PUBKEY).is_none());
    let mirrored: serde_json::Value =
        serde_json::from_str(&got.content).expect("registration content JSON");
    assert!(mirrored.get(field_names::AGENT_PUBKEY).is_none());
    assert!(mirrored.get(field_names::PUBKEY_BOUND_AT).is_none());
}

/// #8341 (voter condition 5): a `--trust-source` restore of a bundle whose
/// `_agents` registration row disagrees with the DESTINATION's ledger (the
/// agent is bound to another key there) neither aborts the whole restore
/// nor rewrites the destination binding: the ledger stays authoritative,
/// the destination row still carries its projection and `memories_fts`
/// stays in step.
#[test]
fn trust_source_restore_of_mismatched_registration_keeps_ledger_8341() {
    use crate::models::field_names;
    let agent = "ai:trusted-restore-mismatch-8341";
    let bind = |conn: &Connection| {
        crate::db::register_agent(conn, agent, "test", &[]).expect("register");
        let kp = crate::identity::keypair::generate(agent).expect("keypair");
        crate::db::bind_agent_pubkey_with_keypair(conn, agent, &kp).expect("bind");
    };
    let src = fresh_conn("restore-mismatch-src-8341");
    bind(&src);
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");
    // #10830 (`S3-P1-2`): both `src` and `dst` are independent nodes whose
    // `register_agent` calls emit independent `signed_events` spines. Drop
    // `src`'s unrelated spine so this test exercises `_agents` binding
    // precedence rather than the #2209 audit-chain fork refusal.
    env.signed_events.clear();
    let dst = fresh_conn("restore-mismatch-dst-8341");
    bind(&dst);
    let ledger_before = crate::storage::agent_pubkey_versions(&dst, agent).expect("history");

    let report =
        import_full_envelope(&dst, &env, &opts_trusted()).expect("trusted restore commits");
    assert!(report.committed, "no silent whole-restore rollback");
    assert_eq!(
        crate::storage::agent_pubkey_versions(&dst, agent).expect("history"),
        ledger_before,
        "a restore never moves the destination binding"
    );
    let (key, bound_at): (String, String) = dst
        .query_row(
            "SELECT pubkey_b64, bound_at FROM agent_pubkey_history
              WHERE agent_id = ?1 AND superseded_at IS NULL",
            [agent],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("open history row");
    let (meta, content): (String, String) = dst
        .query_row(
            "SELECT metadata, content FROM memories WHERE namespace = ?1 AND title = ?2",
            rusqlite::params![
                crate::models::AGENTS_NAMESPACE,
                crate::models::agent_registration_title(agent)
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("one registration row");
    for mirror in [meta, content] {
        let v: serde_json::Value = serde_json::from_str(&mirror).expect("JSON mirror");
        assert_eq!(v[field_names::AGENT_PUBKEY], serde_json::json!(key));
        assert_eq!(v[field_names::PUBKEY_BOUND_AT], serde_json::json!(bound_at));
    }
    dst.execute_batch("INSERT INTO memories_fts(memories_fts, rank) VALUES('integrity-check', 1)")
        .expect("memories_fts in step after a trusted restore");
}

/// ★ HIGH-2: rows violating the write invariants (over-MAX_CONTENT_SIZE,
/// out-of-range priority, non-RFC3339 #1834 valid_from) are refused
/// per-row (skip + WARN + counted) and NOT persisted; the rest of the
/// bundle continues. An invalid link (self-link) is likewise skipped.
/// Fails pre-fix (the v2 route ran ZERO input validation).
#[test]
fn invalid_rows_are_refused_not_persisted_preship_3x7() {
    let src = fresh_conn("invalid-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    let mut oversize = memory_fixture("mem-oversize-3x7", "oversize", "alice");
    oversize.content = "x".repeat(crate::models::MAX_CONTENT_SIZE + 1);
    env.memories.push(oversize);

    let mut bad_priority = memory_fixture("mem-priority-3x7", "bad priority", "alice");
    bad_priority.priority = 9999;
    env.memories.push(bad_priority);

    let mut bad_valid_from = memory_fixture("mem-validfrom-3x7", "bad valid_from", "alice");
    bad_valid_from.valid_from = Some("not-a-timestamp".into());
    env.memories.push(bad_valid_from);

    env.memories
        .push(memory_fixture("mem-good-3x7", "good row", "alice"));

    // Invalid link: self-link on the good row.
    env.links.push(crate::models::MemoryLink {
        source_id: "mem-good-3x7".into(),
        target_id: "mem-good-3x7".into(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: "2026-07-14T00:00:00Z".into(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    });

    let dst = fresh_conn("invalid-dst-");
    let report = import_full_envelope(&dst, &env, &opts_trusted()).expect("import");
    assert_eq!(report.invalid_skipped, 3, "all three invalid rows counted");
    assert_eq!(report.memories, 1, "only the good row landed");
    assert_eq!(report.invalid_links_skipped, 1, "the self-link is refused");
    for id in ["mem-oversize-3x7", "mem-priority-3x7", "mem-validfrom-3x7"] {
        assert!(
            crate::storage::get(&dst, id).expect("get").is_none(),
            "invalid row {id} must NOT be persisted"
        );
    }
    assert!(
        crate::storage::get(&dst, "mem-good-3x7")
            .expect("get")
            .is_some(),
        "the valid row still lands (per-row skip, never a batch drop)"
    );
    let links: i64 = dst
        .query_row("SELECT COUNT(*) FROM memory_links", [], |r| r.get(0))
        .expect("count");
    assert_eq!(links, 0, "the invalid link must NOT be persisted");
    assert_eq!(
        report.warnings.len(),
        4,
        "each refusal carries a WARN, got: {:?}",
        report.warnings
    );
}

/// ★ F1 (audit finding on the HIGH-2 fix): a bundle link whose endpoint
/// memory was SKIPPED earlier in the import (here: an invalid row the
/// HIGH-2 gate refused) must be skipped + counted — NOT reach the raw
/// INSERT, whose `REFERENCES memories(id)` FK (with
/// `PRAGMA foreign_keys=ON`, and `OR IGNORE` NOT covering FK
/// violations) would abort the WHOLE all-or-nothing transaction with
/// zero rows landed. Fails pre-fix (the whole import errors and the
/// good row never lands).
#[test]
fn link_to_skipped_memory_does_not_fk_abort_the_import_preship_3x7_f1() {
    let src = fresh_conn("fk-link-src-");
    let mut env = build_full_envelope(&src, "src", "2026-07-14T00:00:00Z").expect("export");

    // A row the HIGH-2 validation gate will SKIP (priority out of range)…
    let mut bad = memory_fixture("mem-bad-f1", "bad endpoint", "alice");
    bad.priority = 9999;
    env.memories.push(bad);
    // …and a good row that must still land.
    env.memories
        .push(memory_fixture("mem-good-f1", "good endpoint", "alice"));

    let mk_link = |source: &str, target: &str| crate::models::MemoryLink {
        source_id: source.into(),
        target_id: target.into(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: "2026-07-14T00:00:00Z".into(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    // Edge referencing the SKIPPED row (the F1 FK trap)…
    env.links.push(mk_link("mem-bad-f1", "mem-good-f1"));
    // …an edge to an id never present anywhere…
    env.links
        .push(mk_link("mem-good-f1", "mem-never-existed-f1"));
    // …and a control edge between two PRESENT rows (a second good
    // neighbour — a self-link would trip the validity gate instead).
    env.memories
        .push(memory_fixture("mem-good2-f1", "good endpoint 2", "alice"));
    env.links.push(mk_link("mem-good-f1", "mem-good2-f1"));

    let dst = fresh_conn("fk-link-dst-");
    let report = import_full_envelope(&dst, &env, &opts_trusted())
        .expect("the import must COMMIT — a dangling link is a per-row skip, not an abort");
    assert!(report.committed);
    assert_eq!(report.invalid_skipped, 1, "the bad endpoint row skipped");
    assert_eq!(report.memories, 2, "both good rows landed");
    assert_eq!(
        report.links_skipped_missing_endpoint, 2,
        "both dangling edges skipped + counted"
    );
    assert_eq!(report.links, 1, "the control edge landed");
    assert!(
        crate::storage::get(&dst, "mem-good-f1")
            .expect("get")
            .is_some(),
        "the rest of the bundle still commits"
    );
    let links: i64 = dst
        .query_row("SELECT COUNT(*) FROM memory_links", [], |r| r.get(0))
        .expect("count");
    assert_eq!(links, 1, "only the control edge persisted");
    assert!(
        report
            .warnings
            .iter()
            .filter(|w| w.contains("endpoint memory is absent"))
            .count()
            == 2,
        "each dangling edge carries a WARN, got: {:?}",
        report.warnings
    );
}
