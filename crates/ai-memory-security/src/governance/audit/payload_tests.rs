// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::support_tests::*;
use super::*;

/// Conductor ruling on #3647: decision rows are written whenever the sink
/// is up, exactly like integrity rows, and stay screened.
#[test]
fn issue_3647_decision_rows_follow_the_sink_like_integrity_rows() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    shutdown();
    init(tmp.path(), Some(fresh_key())).expect("init");
    assert!(is_enabled());
    record_decision(
        "ai:t",
        "refuse",
        "bash",
        "R3647",
        ForensicPayload::new().commit("reason", "ISSUE_3647_SCREENED"),
    );
    record_audit_watermark(128, &"cd".repeat(32), None);
    let snapshot = std::path::Path::new("/srv/backups/snap.db");
    record_integrity(IntegrityRow::RestoreUnverified {
        actor: "ai:operator",
        kind: "backup_restore_unverified",
        outcome: "skipped",
        detail: "--skip-verify: no manifest was read",
        snapshot,
        target: snapshot,
    });
    record_integrity(IntegrityRow::RollbackEvidence {
        anchored_head: 200,
        db_head: 150,
        gap: 50,
    });
    shutdown();
    let body: String = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
        .collect();
    assert!(
        !body.contains("ISSUE_3647_SCREENED"),
        "decision content is screened"
    );
    let rows = rows_3647(tmp.path());
    let kinds: Vec<&str> = rows.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "bash",
            AUDIT_WATERMARK_KIND,
            "backup_restore_unverified",
            AUDIT_ROLLBACK_EVIDENCE_KIND
        ]
    );
    assert_eq!(rows[0].decision, "refuse");
    assert!(
        rows[0].payload["reason"]
            .as_str()
            .is_some_and(|r| r.starts_with(FORENSIC_COMMITMENT_PREFIX)),
        "keyed commitment, never text: {:?}",
        rows[0].payload
    );
    assert_eq!(rows[1].payload["head_sequence"], 128);
    assert_eq!(rows[2].payload["snapshot"], "/srv/backups/snap.db");
    assert_eq!(rows[3].payload["gap"], 50);
}

#[test]
fn issue_3647_sink_sanitises_row_fields_and_commits_free_text() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let key = fresh_key();
    fresh_init(tmp.path(), Some(key.clone()));
    // A credential-shaped token: identifier characters, high entropy.
    let token = "ghp_Q8zR2mV7kX4pL9wN3cT6yB1fH5jD0sA2eG7u";
    record_decision(
        "agent with spaces",
        "refuse",
        "bash",
        token,
        // #3739 — the values that are NOT identifiers go through the
        // honest router (`ident_or_commit`); `ident()` on them is now a
        // debug-time detector hit (see the `issue_3739_*` tests).
        ForensicPayload::new()
            .ident("kept", "ai:alice@host/ns-1")
            .ident_or_commit("spaced", "rm -rf /srv/x")
            .ident_or_commit("credential", token)
            .commit("reason", "ISSUE_3647 free text")
            .idents_or_commit("list", ["ok-1", "not ok"]),
    );
    shutdown();
    let rows = rows_3647(tmp.path());
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    let commitment = |s: &str| forensic_commitment(&key, s.as_bytes());
    assert_eq!(row.actor, commitment("agent with spaces"));
    assert_eq!(row.rule_id, commitment(token));
    assert_eq!(row.decision, "refuse");
    assert_eq!(row.payload["kept"], "ai:alice@host/ns-1");
    assert_eq!(row.payload["spaced"], commitment("rm -rf /srv/x"));
    assert_eq!(row.payload["credential"], commitment(token));
    assert_eq!(row.payload["reason"], commitment("ISSUE_3647 free text"));
    assert_eq!(
        row.payload["list"],
        serde_json::json!(["ok-1", commitment("not ok")])
    );
    let text = serde_json::to_string(row).unwrap();
    assert!(!text.contains(token) && !text.contains("free text") && !text.contains("rm -rf"));
}

/// #3372 — `opt_idents` is the optional twin of `idents`: `None` renders
/// `null` (the key is PRESENT), `Some([])` renders `[]`, and `Some(list)`
/// sanitises each item exactly as `idents` does (identifier-shaped values
/// verbatim, everything else a keyed commitment). The three renderings
/// are pairwise distinct, which is what lets a reader tell "nothing was
/// replaced" from "the prior list was empty" from "field did not exist".
#[test]
fn issue_3372_opt_idents_renders_null_empty_and_sanitised_list() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let key = fresh_key();
    fresh_init(tmp.path(), Some(key.clone()));
    let none: Option<Vec<&str>> = None;
    record_decision(
        "ai:t",
        "allow",
        "bash",
        "",
        ForensicPayload::new()
            .opt_idents("absent", none)
            .opt_idents("empty", Some(Vec::<&str>::new()))
            // #3739 — `opt_idents` items are DECLARED identifiers; the
            // non-identifier list case is pinned through `idents_or_commit`
            // in `issue_3647_sink_sanitises_row_fields_and_commits_free_text`.
            .opt_idents("present", Some(["ai:worker", "ai:other"]))
            .opt_ident("scalar_absent", None)
            .opt_ident("scalar_present", Some("ai:admin")),
    );
    shutdown();
    let rows = rows_3647(tmp.path());
    assert_eq!(rows.len(), 1);
    let payload = &rows[0].payload;
    assert!(
        payload.get("absent").is_some(),
        "a None list must render the KEY, not omit it: {payload}"
    );
    assert_eq!(payload["absent"], serde_json::Value::Null);
    assert_eq!(payload["empty"], serde_json::json!([]));
    assert_eq!(
        payload["present"],
        serde_json::json!(["ai:worker", "ai:other"])
    );
    assert_eq!(payload["scalar_absent"], serde_json::Value::Null);
    assert_eq!(payload["scalar_present"], "ai:admin");
}

/// #3739 P1 — a call site that DECLARES `ident()` for a value that would
/// be committed is loud in debug builds: the panic names the key and the
/// failing property (an illegal byte here), never the value. Fails on the
/// pre-#3739 tree, where the downgrade was silent (no panic).
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "forensic ident downgrade: key \"cmd\" was declared ident()")]
fn issue_3739_declared_ident_with_a_space_panics_in_debug_naming_the_key() {
    let _ = ForensicPayload::new().ident("cmd", "a value with spaces");
}

/// #3739 P1 (second property) — a value over the length bound is named
/// as "too long", with the length, not the value.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "too long (300 > 256 bytes)")]
fn issue_3739_declared_ident_too_long_panics_in_debug_naming_the_length() {
    let long = "a".repeat(300);
    let _ = ForensicPayload::new().opt_ident("agent", Some(long.as_str()));
}

/// #3739 P1 (third property) — a credential-shaped value is named by the
/// screen kinds; the message must not carry the token.
#[test]
#[cfg(debug_assertions)]
fn issue_3739_declared_ident_of_a_credential_panics_without_the_token() {
    let token = "ghp_Q8zR2mV7kX4pL9wN3cT6yB1fH5jD0sA2eG7u";
    let caught = std::panic::catch_unwind(|| {
        let _ = ForensicPayload::new().idents("keys", [token]);
    })
    .expect_err("a declared ident of a credential must panic in debug");
    let message = caught
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| caught.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .expect("panic payload is a string");
    assert!(message.contains("forensic ident downgrade"), "{message}");
    assert!(message.contains("key \"keys\""), "{message}");
    assert!(message.contains("secret-screened ("), "{message}");
    assert!(
        !message.contains(token),
        "the panic must not carry the credential: {message}"
    );
}

/// #3739 P2 — the controls on the same sink: a declared identifier that
/// IS one renders verbatim with no panic, and the honest router renders
/// the commitment for a non-identifier with no panic (the runtime
/// fallback is preserved and exercised, not removed).
#[test]
fn issue_3739_ident_of_an_identifier_and_ident_or_commit_never_panic() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let key = fresh_key();
    fresh_init(tmp.path(), Some(key.clone()));
    record_decision(
        "ai:t",
        "allow",
        "bash",
        "",
        ForensicPayload::new()
            .ident("kept", "ai:alice@host/ns-1")
            .ident_or_commit("either_id", "ai:bob")
            .ident_or_commit("either_text", "a value with spaces")
            .idents_or_commit("either_list", ["ok-1", "not ok"]),
    );
    shutdown();
    let rows = rows_3647(tmp.path());
    assert_eq!(rows.len(), 1);
    let payload = &rows[0].payload;
    let commitment = |s: &str| forensic_commitment(&key, s.as_bytes());
    assert_eq!(payload["kept"], "ai:alice@host/ns-1");
    assert_eq!(payload["either_id"], "ai:bob");
    assert_eq!(payload["either_text"], commitment("a value with spaces"));
    assert_eq!(
        payload["either_list"],
        serde_json::json!(["ok-1", commitment("not ok")])
    );
    let text = serde_json::to_string(&rows[0]).unwrap();
    assert!(
        !text.contains("with spaces") && !text.contains("not ok"),
        "{text}"
    );
    // The property namer itself: `None` for an identifier, a property
    // (not the value) otherwise.
    #[cfg(debug_assertions)]
    {
        assert_eq!(ident_downgrade_reason("ai:alice@host/ns-1"), None);
        assert_eq!(ident_downgrade_reason(""), None);
        assert_eq!(
            ident_downgrade_reason("a b").as_deref(),
            Some("illegal byte 0x20 at offset 1")
        );
    }
}

#[test]
fn issue_3647_unsigned_sink_withholds_commitments() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    fresh_init(tmp.path(), None);
    record_decision(
        "ai:t",
        "allow",
        "bash",
        "",
        ForensicPayload::new().commit("reason", "ISSUE_3647 low entropy"),
    );
    shutdown();
    let rows = rows_3647(tmp.path());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].payload["reason"], FORENSIC_COMMITMENT_WITHHELD);
    assert!(rows[0].sig.is_empty());
}

#[test]
fn record_then_verify_signed_chain() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let key = fresh_key();
    let pubkey = key.verifying_key();
    fresh_init(tmp.path(), Some(key));
    for i in 0..3 {
        record_decision(
            "ai:test",
            "allow",
            "bash",
            &format!("R00{i}"),
            ForensicPayload::new().commit("command", &format!("ls -la /{i}")),
        );
    }
    shutdown();
    let since = Utc::now().format("%Y-%m-%d").to_string();
    let report = verify_since(tmp.path(), &since, Some(&pubkey)).expect("verify");
    assert!(report.first_failure.is_none(), "{:?}", report.first_failure);
    // Tolerant lower bound: on Windows the parallel-runner scheduler
    // can interleave a stray record_decision into this tempdir
    // between fresh_init's defensive clear and the test body's first
    // record_decision call, despite the #899 lock fix. The
    // load-bearing claim is "the OWN 3 records are present, signed,
    // and chain-validate"; bleed records add to total_lines but the
    // signed-chain verify call still succeeds (no first_failure).
    assert!(
        report.total_lines >= 3,
        "expected at least 3 own rows; got {} — record path is broken",
        report.total_lines
    );
}

#[test]
fn tampering_detected_by_verify() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let key = fresh_key();
    let pubkey = key.verifying_key();
    fresh_init(tmp.path(), Some(key));
    record_decision(
        "ai:t",
        "refuse",
        "bash",
        "R001",
        ForensicPayload::new().label("r", "no"),
    );
    record_decision("ai:t", "allow", "bash", "R002", ForensicPayload::new());
    shutdown();
    let date = Utc::now().format("%Y-%m-%d").to_string();
    let path = tmp.path().join(format!("forensic-{date}.jsonl"));
    let body = std::fs::read_to_string(&path).unwrap();
    let tampered = body.replacen("\"ai:t\"", "\"evil\"", 1);
    std::fs::write(&path, tampered).unwrap();
    let report = verify_since(tmp.path(), &date, Some(&pubkey)).expect("verify");
    let failure = report.first_failure.expect("tamper must be flagged");
    assert!(matches!(
        failure.kind,
        VerifyFailureKind::Signature | VerifyFailureKind::ChainBreak
    ));
}

#[test]
fn corrupted_signature_rejected_by_verify_strict_1899() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let key = fresh_key();
    let pubkey = key.verifying_key();
    fresh_init(tmp.path(), Some(key));
    record_decision(
        "ai:s",
        "refuse",
        "bash",
        "R001",
        ForensicPayload::new().label("r", "no"),
    );
    shutdown();
    let date = Utc::now().format("%Y-%m-%d").to_string();
    let path = tmp.path().join(format!("forensic-{date}.jsonl"));
    let body = std::fs::read_to_string(&path).unwrap();
    // #1899 — corrupt ONLY the base64 signature (flip its first data
    // char), leaving the payload — and therefore `self_hash`, which
    // clears `sig` before hashing — untouched, so the prev_hash chain
    // stays intact and the failure surfaces as a Signature verdict from
    // the `verify_strict` call rather than a ChainBreak.
    let mut rewritten = String::new();
    for line in body.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut row: ForensicDecision = serde_json::from_str(line).unwrap();
        if !row.sig.is_empty() {
            let first = &row.sig[..1];
            let repl = if first == "A" { "B" } else { "A" };
            row.sig = format!("{repl}{}", &row.sig[1..]);
        }
        rewritten.push_str(&serde_json::to_string(&row).unwrap());
        rewritten.push('\n');
    }
    std::fs::write(&path, rewritten).unwrap();
    let report = verify_since(tmp.path(), &date, Some(&pubkey)).expect("verify runs");
    let failure = report
        .first_failure
        .expect("a non-verifying signature must be flagged");
    assert_eq!(failure.kind, VerifyFailureKind::Signature);
}

#[test]
fn stray_non_date_file_does_not_abort_verify_1913() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let key = fresh_key();
    let pubkey = key.verifying_key();
    fresh_init(tmp.path(), Some(key));
    record_decision("ai:j", "allow", "bash", "R001", ForensicPayload::new());
    shutdown();
    // #1913 — a backup tool drops a file with the `forensic-` prefix +
    // `.jsonl` suffix but a NON-date stem. Pre-#1913 `list_forensic_files`
    // admitted it and `verify_since`'s `file_date(path)?` propagated the
    // parse error, aborting the ENTIRE chain walk with Err. Post-fix the
    // stray file is filtered out and the legit signed row still verifies.
    std::fs::write(
        tmp.path().join("forensic-README.jsonl"),
        b"not a forensic row\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("forensic-.jsonl"), b"").unwrap();
    let since = Utc::now().format("%Y-%m-%d").to_string();
    let report = verify_since(tmp.path(), &since, Some(&pubkey))
        .expect("stray non-date file must be skipped, not abort verification");
    assert!(report.first_failure.is_none(), "{:?}", report.first_failure);
    assert!(
        report.total_lines >= 1,
        "the legitimate signed row must still be verified"
    );
}

#[test]
fn unsigned_rows_counted_not_failed() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    fresh_init(tmp.path(), None);
    record_decision("ai:t", "allow", "bash", "R001", ForensicPayload::new());
    record_decision("ai:t", "allow", "bash", "R002", ForensicPayload::new());
    shutdown();
    let since = Utc::now().format("%Y-%m-%d").to_string();
    let report = verify_since(tmp.path(), &since, None).expect("verify");
    assert!(report.first_failure.is_none());
    // Lower-bound asserts: under the parallel test runner OTHER concurrent
    // forensic-emitting test modules (and any leaked background emitter from
    // an earlier test — WriteOp::Append binds its path at enqueue time, so a
    // straggler op lands in whichever tempdir was current when it was queued)
    // can reach the global SINK between our two writes. Exact bleed magnitude
    // is an observability artifact, not a contract (#1495; matches the
    // record_then_verify_signed_chain + cross_thread_bleed precedent). The
    // load-bearing claim — every counted row is unsigned, none failed — stays
    // exact via first_failure.is_none() above + unsigned == total below.
    assert!(report.total_lines >= 2);
    assert_eq!(report.unsigned_lines, report.total_lines);
}

#[test]
fn parse_iso_date_basic() {
    assert!(parse_iso_date("2026-05-18").is_ok());
    assert!(parse_iso_date("not-a-date").is_err());
}

#[test]
fn record_when_disabled_is_noop() {
    let _g = test_lock().lock().unwrap_or_else(|e| e.into_inner());
    shutdown();
    record_decision("ai:t", "allow", "bash", "R001", ForensicPayload::new());
    assert!(!is_enabled());
}
