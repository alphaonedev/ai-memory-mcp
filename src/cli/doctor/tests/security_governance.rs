// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `ai-memory doctor` (security governance).

#![allow(clippy::too_many_lines, clippy::similar_names)]

use super::*;

/// v1.0.0 #3705 — the transit-encryption section renders THIRD, carries
/// the ordered fact keys, reports the selector as the floor when unset,
/// folds the webhook census in once the store is open, and never
/// refuses (doctor is the detector).
#[test]
fn local_run_transit_encryption_section_is_third_3705() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    assert_eq!(report.sections[2].name, SECTION_TRANSIT_ENCRYPTION);
    let transit = find(&report, SECTION_TRANSIT_ENCRYPTION);
    let keys: Vec<&str> = transit.facts.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            "mandate",
            "listener_tls",
            "tls_profile",
            "local_tls_material",
            "require_tls_token",
            "downgrade_paths_armed",
            "mcp_federation_forward_url",
            "store_url_sslmode",
            "webhook_plaintext_targets",
            "llm_egress_plaintext",
            "boot_verdict",
        ]
    );
    assert!(
        fact(transit, "tls_profile").contains("interop")
            && fact(transit, "tls_profile").contains("aws-lc-rs"),
        "default tls_profile fact must advertise interop + aws-lc-rs: {:?}",
        fact(transit, "tls_profile")
    );
    assert_eq!(
        fact(transit, "mandate"),
        crate::transit_encryption::MANDATE,
        "the mandate is stated verbatim"
    );
    assert_eq!(fact(transit, "require_tls_token"), "unset (floor)");
    assert_eq!(fact(transit, "downgrade_paths_armed"), "none");
    assert_eq!(fact(transit, "store_url_sslmode"), "sqlite (no store URL)");
    assert_eq!(
        fact(transit, "webhook_plaintext_targets"),
        "0 (refused at dispatch and at create)",
        "an open store with no subscriptions reports an observed zero"
    );
    assert!(
        fact(transit, "boot_verdict").starts_with("boots with in-process TLS only"),
        "{:?}",
        fact(transit, "boot_verdict")
    );
    assert!(
        fact(transit, "listener_tls").contains("unobservable"),
        "the daemon's argv is unobservable from doctor"
    );
    assert!(
        fact(transit, "local_tls_material").starts_with("absent")
            || fact(transit, "local_tls_material").starts_with("present"),
        "#3709: the local certificate is reported absent or present, never invented: {:?}",
        fact(transit, "local_tls_material")
    );
    assert!(
        !fact(transit, "local_tls_material").contains("enterprise PKI required"),
        "a singleton (fresh store, no fleet signal) may mint its local certificate: \
         the local_tls_material fact must not demand enterprise PKI"
    );
}

/// #3863 — doctor must never render a forward URL the boot gate refuses as
/// `https`. The three `http:` spellings that parse (WHATWG, the grammar
/// reqwest uses) to a cleartext `http://` request, the non-http schemes
/// and an empty value all render as REFUSES, and the line agrees with the
/// gate itself.
#[test]
fn doctor_never_renders_a_bypassing_forward_url_as_https_3863() {
    for raw in [
        "http:/peer:9077",
        "http:peer:9077",
        r"http:\\evil/x",
        "http://peer:9077",
        "ws://h:9077",
        "httpx://h",
        "peer.example:9077",
        "",
    ] {
        let (text, refuses) = forward_url_posture(Some(raw));
        assert!(
            !text.starts_with("https"),
            "{raw:?} rendered as {text:?} — a false attestation"
        );
        assert!(refuses, "{raw:?}: the line must say the next boot refuses");
        assert!(text.contains("REFUSES boot"), "{raw:?}: {text:?}");
        let cfg = crate::config::AppConfig {
            mcp_federation_forward_url: Some(raw.to_string()),
            ..Default::default()
        };
        assert!(
            crate::transit_encryption::enforce_config_urls(&cfg).is_err(),
            "{raw:?}: doctor says REFUSES, so the gate must refuse"
        );
    }
    let (text, refuses) = forward_url_posture(Some("https://user:tok@peer:9077/api?k=v"));
    assert_eq!(
        text, "https (https://peer:9077)",
        "origin only, never the token"
    );
    assert!(!refuses);
    assert_eq!(forward_url_posture(None), ("unset".to_string(), false));
}

/// #9367 V-5 — with a forward URL configured, doctor says whether
/// `AI_MEMORY_AGENT_API_KEY_FILE` is set: `set` or `unset` only, never the
/// path or the file content; with no forward URL there is no such fact.
/// The transit section builds the fact from this one function.
#[test]
fn doctor_reports_the_forward_key_variable_set_or_unset_only_9367() {
    use std::ffi::OsStr;
    const URL: &str = "https://peer:9077";
    const PATH: &str = "/srv/agent-9367/agent.token";
    assert_eq!(forward_agent_key_file_fact(None, None), None);
    assert_eq!(
        forward_agent_key_file_fact(None, Some(OsStr::new(PATH))),
        None
    );
    assert_eq!(
        forward_agent_key_file_fact(Some(URL), None).as_deref(),
        Some("unset")
    );
    assert_eq!(
        forward_agent_key_file_fact(Some(URL), Some(OsStr::new(""))).as_deref(),
        Some("unset"),
        "an empty value is unset, as the forwarder and bind-api-key read it"
    );
    let set = forward_agent_key_file_fact(Some(URL), Some(OsStr::new(PATH)));
    assert_eq!(set.as_deref(), Some("set"));
    // The production text is every line outside the file's test modules
    // (the ONE resolver, #9367): a production fn may carry a test-only
    // seam statement, and production after a test module still counts.
    let production = crate::test_resolver::cfg_test_modules::strip_cfg_test_inline_mods(
        include_str!("../sections_security.rs"),
    );
    assert_eq!(
        production.matches("forward_agent_key_file_fact(").count(),
        2,
        "the definition plus the one transit-section call"
    );
    assert!(
        production.contains("\"mcp_forward_agent_key_file\""),
        "the transit section names the fact"
    );
}

/// v1.0.0 #3700 — the detector section renders right after Configuration
/// (the #3714 declared-shape section is absent under skip_config),
/// carries the store-derived registry count once the store is open, and
/// keeps the argv-only signals `unobservable` (doctor cannot see the
/// daemon's command line) rather than reporting them absent.
#[test]
fn local_run_deployment_shape_detector_is_second_and_registry_aware_3700() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    assert_eq!(report.sections[1].name, SECTION_DEPLOYMENT_SHAPE_DETECTOR);
    let shape = find(&report, SECTION_DEPLOYMENT_SHAPE_DETECTOR);
    let keys: Vec<&str> = shape.facts.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            "declared_shape",
            "observed_floor",
            "signals_present",
            "signals_unobservable",
            "registered_agents",
            "undeclared_promotion",
            "promotion_line",
            "posture",
            "posture_origin",
            "protections_off",
            "protections_off_list",
            "boot_verdict",
        ]
    );
    assert_eq!(fact(shape, "registered_agents"), "0");
    let unobservable = fact(shape, "signals_unobservable");
    for argv_only in [
        crate::config::shape::detector::SIGNAL_OUTBOUND_PEERS,
        crate::config::shape::detector::SIGNAL_LISTENER_MTLS,
    ] {
        assert!(
            unobservable.contains(argv_only),
            "{argv_only} must be unobservable from doctor, got {unobservable:?}"
        );
    }
    assert!(
        !fact(shape, "signals_present")
            .contains(crate::config::shape::detector::SIGNAL_AGENT_REGISTRY),
        "an empty registry is not a fleet signal"
    );
}

#[test]
fn local_run_governance_section_empty_is_info() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let gov = find(&report, "Governance");
    assert_eq!(gov.severity, Severity::Info);
    assert_eq!(fact(gov, "namespaces_with_policy"), "0");
    assert_eq!(fact(gov, "namespaces_without_policy"), "0");
    assert_eq!(fact(gov, "inheritance_depth"), "empty");
    assert_eq!(fact(gov, "oldest_pending_age_secs"), "queue_empty");
    assert_eq!(fact(gov, "pending_actions_total"), "0");
}

#[test]
fn corrupt_governance_section_is_critical_and_lists_every_standard_4285() {
    use crate::storage::CorruptStandard;
    let none = section_corrupt_governance_4285(Ok(Vec::new()), "sqlite");
    assert!(matches!(none.severity, Severity::Info));
    let two = section_corrupt_governance_4285(
        Ok(vec![
            CorruptStandard {
                namespace: "a".into(),
                standard_id: "s1".into(),
                error: "e1".into(),
            },
            CorruptStandard {
                namespace: "b".into(),
                standard_id: "s2".into(),
                error: "e2".into(),
            },
        ]),
        "postgres",
    );
    assert!(matches!(two.severity, Severity::Critical));
    assert!(two.facts.iter().any(|(k, _)| k == "corrupt::a"));
    assert!(two.facts.iter().any(|(k, _)| k == "corrupt::b"));
    assert!(two.note.as_deref().unwrap_or("").contains("Owner"));
    let unread = section_corrupt_governance_4285(Err(anyhow::anyhow!("boom")), "sqlite");
    assert!(matches!(unread.severity, Severity::Critical));
}

#[test]
fn governance_section_critical_when_pending_older_than_24h() {
    let env = TestEnv::fresh();
    // Open the DB once to materialize schema, then write a pending row.
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let twenty_five_hours_ago = (chrono::Utc::now() - chrono::Duration::hours(25)).to_rfc3339();
        conn.execute(
            "INSERT INTO pending_actions \
             (id, action_type, namespace, payload, requested_by, requested_at, status) \
             VALUES ('p1', 'store', 'ns', '{}', 'agent', ?1, 'pending')",
            params![twenty_five_hours_ago],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let gov = find(&report, "Governance");
    assert_eq!(gov.severity, Severity::Critical);
    assert!(gov.note.as_ref().unwrap().contains("24h"));
    // pending_actions_total reflects the row.
    assert_eq!(fact(gov, "pending_actions_total"), "1");
    // overall picks the Critical from Governance.
    assert_eq!(report.overall, Severity::Critical);
}

#[test]
fn governance_section_info_when_pending_younger_than_24h() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let one_hour_ago = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        conn.execute(
            "INSERT INTO pending_actions \
             (id, action_type, namespace, payload, requested_by, requested_at, status) \
             VALUES ('p2', 'store', 'ns', '{}', 'agent', ?1, 'pending')",
            params![one_hour_ago],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let gov = find(&report, "Governance");
    // 1h pending — under the 24h threshold; Info, no critical bump.
    assert_eq!(gov.severity, Severity::Info);
    assert_eq!(fact(gov, "pending_actions_total"), "1");
    // The age fact is set to a numeric string, not "queue_empty".
    let age_str = fact(gov, "oldest_pending_age_secs");
    assert!(
        age_str.parse::<i64>().is_ok(),
        "expected numeric age, got {age_str}"
    );
}

#[test]
fn governance_section_warns_on_approved_without_marker_4345() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO pending_actions \
             (id, action_type, namespace, payload, requested_by, requested_at, status) \
             VALUES ('p4345', 'store', 'ns', '{}', 'agent', ?1, 'approved')",
            params![now],
        )
        .unwrap();
    }
    let report = run_local_collect(&env.db_path);
    let gov = find(&report, "Governance");
    assert_eq!(fact(gov, "approved_without_marker"), "1");
    assert_eq!(gov.severity, Severity::Warning, "{gov:?}");
}

#[test]
fn governance_section_with_namespace_chain_reports_depths() {
    let env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        for (ns, parent) in [
            ("root", None::<&str>),
            ("a", Some("root")),
            ("a/b", Some("a")),
        ] {
            conn.execute(
                "INSERT INTO namespace_meta (namespace, parent_namespace, updated_at) \
                 VALUES (?1, ?2, ?3)",
                params![ns, parent, now],
            )
            .unwrap();
        }
    }
    let report = run_local_collect(&env.db_path);
    let gov = find(&report, "Governance");
    assert_eq!(gov.severity, Severity::Info);
    let depth = fact(gov, "inheritance_depth");
    assert!(depth.contains("d0=") && depth.contains("d1=") && depth.contains("d2="));
    assert_eq!(fact(gov, "namespaces_without_policy"), "3");
}

// -------------------------------------------------------------------
// L1-4 — Reflection Health section tests
// -------------------------------------------------------------------

fn forensic_report(
    tail: std::result::Result<Option<String>, String>,
    future: &[&str],
) -> crate::governance::audit::ForensicTailReport {
    crate::governance::audit::ForensicTailReport {
        dir: PathBuf::from("/var/lib/ai-memory/audit"),
        tail,
        future_dated: future.iter().map(PathBuf::from).collect(),
        not_writable: None,
    }
}

/// #4302 — a sink that cannot append is Critical, with the cause named.
#[test]
fn forensic_section_is_critical_when_the_log_is_not_writable_4302() {
    let mut report = forensic_report(Ok(Some("ef".repeat(32))), &[]);
    report.not_writable = Some("the forensic directory is not writable: EACCES".into());
    let s = section_forensic_log_4199(&report);
    assert_eq!(s.severity, Severity::Critical);
    assert_eq!(fact(&s, "writable"), "NO");
    assert!(fact(&s, "write_cause").contains("EACCES"));
}

#[test]
fn forensic_section_is_info_for_a_healthy_or_empty_chain_4199() {
    for tail in [Ok(None), Ok(Some("ab".repeat(32)))] {
        let s = section_forensic_log_4199(&forensic_report(tail, &[]));
        assert_eq!(s.name, SECTION_FORENSIC_LOG);
        assert_eq!(s.severity, Severity::Info);
    }
}

#[test]
fn forensic_section_is_critical_and_names_the_cause_when_unavailable_4199() {
    let s = section_forensic_log_4199(&forensic_report(Err("disk read failed".into()), &[]));
    assert_eq!(s.severity, Severity::Critical);
    assert_eq!(fact(&s, FACT_CHAIN_TAIL), "UNAVAILABLE");
    assert_eq!(fact(&s, "cause"), "disk read failed");
}

#[test]
fn forensic_section_is_critical_for_a_future_dated_file_4203() {
    let s = section_forensic_log_4199(&forensic_report(
        Ok(Some("cd".repeat(32))),
        &["/var/lib/ai-memory/audit/forensic-2099-01-01.jsonl"],
    ));
    assert_eq!(s.severity, Severity::Critical);
    assert!(fact(&s, "future_dated_files").contains("forensic-2099-01-01.jsonl"));
}

// -------------------------------------------------------------------
// #3651 — logging pipeline section
// -------------------------------------------------------------------

#[test]
fn logging_section_is_info_when_not_configured_3651() {
    let s = section_logging_pipeline_3651(&pipeline_status(
        crate::logging::LogPipelineState::NotConfigured,
    ));
    assert_eq!(s.severity, Severity::Info);
    assert!(s.note.is_none());
}

#[test]
fn logging_section_is_critical_and_names_the_error_when_failed_3651() {
    let mut status = pipeline_status(crate::logging::LogPipelineState::Failed);
    status.sink = Some(crate::config::LogSink::Syslog);
    status.failure = Some("requires a build with `--features syslog`".into());
    let s = section_logging_pipeline_3651(&status);
    assert_eq!(s.severity, Severity::Critical);
    assert!(s.facts.contains(&("sink".into(), "syslog".into())));
    assert!(
        s.facts
            .iter()
            .any(|(k, v)| k == "error" && v.contains("--features syslog"))
    );
    assert!(s.note.as_deref().is_some_and(|n| n.contains("exit 78")));
}

#[test]
fn logging_section_warns_when_an_active_sink_lost_records_3651() {
    let mut status = pipeline_status(crate::logging::LogPipelineState::Active);
    status.sink = Some(crate::config::LogSink::File);
    status.records_delivered = Some(10);
    status.write_failures = Some(0);
    status.queue_dropped = Some(0);
    status.last_delivery_unix_ms = Some(1_700_000_000_000);
    let clean = section_logging_pipeline_3651(&status);
    assert_eq!(clean.severity, Severity::Info);
    assert!(
        clean
            .facts
            .contains(&("records_delivered".into(), "10".into()))
    );

    status.queue_dropped = Some(3);
    let lossy = section_logging_pipeline_3651(&status);
    assert_eq!(lossy.severity, Severity::Warning);
    assert!(lossy.facts.contains(&("queue_dropped".into(), "3".into())));
}

// -------------------------------------------------------------------
// Render helpers
// -------------------------------------------------------------------

/// #4024 S3 - the postgres transition-identity section renders the count
/// (Info) and never reports an unreadable count as 0 (Critical).
#[cfg(feature = "sal-postgres")]
#[test]
fn postgres_transition_identities_section_renders_count_and_error_4024() {
    let ok = transition_identities_section_4024(Ok(42));
    assert_eq!(ok.name, SECTION_TRANSITION_IDENTITIES);
    assert_eq!(ok.severity, Severity::Info);
    assert!(
        ok.facts
            .iter()
            .any(|(k, v)| k == FACT_ACTION_TRANSITION_NONCES && v == "42"),
        "facts: {:?}",
        ok.facts
    );
    let bad = transition_identities_section_4024(Err(anyhow::anyhow!("pg down")));
    assert_eq!(bad.severity, Severity::Critical);
    assert!(
        !bad.facts
            .iter()
            .any(|(k, _)| k == FACT_ACTION_TRANSITION_NONCES),
        "an unreadable count must not be rendered as a number: {:?}",
        bad.facts
    );
    assert!(
        bad.facts
            .iter()
            .any(|(k, v)| k == "error" && v.contains("pg down"))
    );
}
