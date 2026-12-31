// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `ai-memory doctor` (core).

#![allow(clippy::too_many_lines, clippy::similar_names)]

use super::*;

#[test]
fn severity_rank_orders_critical_highest() {
    assert!(Report::rank(Severity::Critical) > Report::rank(Severity::Warning));
    assert!(Report::rank(Severity::Warning) > Report::rank(Severity::Info));
    assert!(Report::rank(Severity::Info) > Report::rank(Severity::NotAvailable));
}

#[test]
fn severity_label_renders_for_every_variant() {
    assert_eq!(Severity::Info.label(), "INFO");
    assert_eq!(Severity::Warning.label(), "WARN");
    assert_eq!(Severity::Critical.label(), "CRIT");
    assert_eq!(Severity::NotAvailable.label(), "N/A ");
}

#[test]
fn severity_serializes_lowercase_and_round_trips() {
    // The Serialize derive uses `rename_all = "lowercase"`. We don't
    // derive Deserialize, so we round-trip via the JSON Value form.
    let s = serde_json::to_value(Severity::Critical).unwrap();
    assert_eq!(s, serde_json::Value::String("critical".into()));
    let s = serde_json::to_value(Severity::NotAvailable).unwrap();
    assert_eq!(s, serde_json::Value::String("notavailable".into()));
}

#[test]
fn compute_overall_picks_critical_when_present() {
    let mut r = mk_report(vec![
        mk_section("A", Severity::Info),
        mk_section("B", Severity::Critical),
        mk_section("C", Severity::Warning),
    ]);
    r.compute_overall();
    assert_eq!(r.overall, Severity::Critical);
}

#[test]
fn compute_overall_picks_warning_when_no_critical() {
    let mut r = mk_report(vec![
        mk_section("A", Severity::Info),
        mk_section("B", Severity::Warning),
    ]);
    r.compute_overall();
    assert_eq!(r.overall, Severity::Warning);
}

#[test]
fn compute_overall_picks_info_when_no_warnings_or_critical() {
    let mut r = mk_report(vec![
        mk_section("A", Severity::NotAvailable),
        mk_section("B", Severity::Info),
    ]);
    r.compute_overall();
    assert_eq!(r.overall, Severity::Info);
}

#[test]
fn compute_overall_handles_empty_sections() {
    let mut r = mk_report(vec![]);
    r.compute_overall();
    // unwrap_or fallback path — empty iterator collapses to Info.
    assert_eq!(r.overall, Severity::Info);
}

#[test]
fn compute_overall_only_n_a_yields_n_a() {
    let mut r = mk_report(vec![
        mk_section("A", Severity::NotAvailable),
        mk_section("B", Severity::NotAvailable),
    ]);
    r.compute_overall();
    assert_eq!(r.overall, Severity::NotAvailable);
}

// -------------------------------------------------------------------
// ReportSection / Report serde shape
// -------------------------------------------------------------------

#[test]
fn report_section_serializes_with_expected_keys() {
    let section = ReportSection {
        name: "Storage".into(),
        severity: Severity::Warning,
        facts: vec![("total".into(), "5".into())],
        note: Some("hello".into()),
    };
    let v = serde_json::to_value(&section).unwrap();
    assert_eq!(v["name"], "Storage");
    assert_eq!(v["severity"], "warning");
    // Facts is a list of 2-tuples encoded as JSON arrays.
    assert!(v["facts"].is_array());
    assert_eq!(v["facts"][0][0], "total");
    assert_eq!(v["facts"][0][1], "5");
    assert_eq!(v["note"], "hello");
}

#[test]
fn report_section_skips_note_when_none() {
    let section = ReportSection {
        name: "Recall".into(),
        severity: Severity::Info,
        facts: vec![],
        note: None,
    };
    let v = serde_json::to_value(&section).unwrap();
    assert!(
        v.get("note").is_none(),
        "note=None must be skipped per #[serde(skip_serializing_if)]"
    );
}

#[test]
fn report_top_level_serialization_has_all_fields() {
    let r = mk_report(vec![mk_section("S", Severity::Info)]);
    let v = serde_json::to_value(&r).unwrap();
    for k in ["mode", "source", "generated_at", "sections", "overall"] {
        assert!(v.get(k).is_some(), "expected key {k} in JSON");
    }
    assert_eq!(v["sections"].as_array().unwrap().len(), 1);
}

// -------------------------------------------------------------------
// Local-DB mode — basic happy path
// -------------------------------------------------------------------

#[test]
fn local_run_on_empty_db_produces_nineteen_sections_3582_3124() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    assert_eq!(report.mode, "local");
    // L1-4 added "Reflection Health"; #1146 added
    // "LLM Reachability (#1146)"; #1598 added
    // "Embeddings Reachability (#1598)"; #1964 added
    // "Recall Index Coverage (#1964)"; #1965 added
    // "Corpus Lifecycle (#1965)"; #2167 added
    // "Embedding Space Census (#2167)"; #2985 added
    // "Atomisation Curator"; #3166 prepended "Configuration";
    // #3147/#3155 inserted "Identity" after Configuration — total is
    // now 16; #3471 appended "Wake hub (#3471)"; #3582 added
    // "Federation peer authorization" before the database open and
    // Identity — total is now 18; #3124 added the unconditional
    // "Unstamped owners (#3124)" census after "Corpus Lifecycle (#1965)"
    // — total is now 19; #3700 inserted "Deployment shape detector
    // (#3700)" after Configuration (the #3714 declared-shape section
    // that precedes it is CONDITIONAL and absent under skip_config, which
    // `run_local_collect` sets) — total is now 20; #3705
    // inserted "Transit encryption (#3705)" after the detector (every
    // transit surface versus the mandate, the pre-upgrade detector) —
    // total is now 21.
    // #3651 inserted "Logging pipeline (#3651)" after the transit section
    // (the log sink is initialised before any command runs) — total is
    // now 23. #3975 inserted "Audit trail (#3975)" right after it — total
    // is now 24.
    //
    // #3264 note: "Postgres extensions (#3264)" is an additional CONDITIONAL
    // section — emitted only when `store_url::resolve_store_url(None)`
    // yields a `postgres://` DSN, or errors. #3264 review fix (B3):
    // `run_local_collect` holds a `StoreUrlEnvGuard` and CLEARS both
    // store-url channels, which is what actually guarantees "no store
    // URL in the process env" here. It is NOT true that every test
    // setting one is subprocess-isolated — `src/store_url.rs`'s own
    // in-process tests set `AI_MEMORY_STORE_URL` to a `postgres://`
    // DSN under that same lock. The count stays at the pinned total on a
    // SQLite deployment, which is the invariant this test pins.
    //
    // #3471 note: "Wake hub (#3471)" is UNCONDITIONAL — it reads only the
    // filesystem and this process's own RLIMIT_NOFILE, so it costs nothing
    // on a host with no hub and reports `configured = no` there.
    // #4199 — "Forensic audit log (#4199)" renders before the database open.
    // #4285 note: "Corrupt governance standards (#4285)" is UNCONDITIONAL
    // (a sqlite census right after "Governance"; a postgres twin is added
    // only on a `postgres://` deployment), so the sqlite count is 26.
    // #10840 note: "Swarm Guard & Housekeeping" is UNCONDITIONAL (a read-only
    // sqlite + config telemetry section right after "Atomisation Curator"),
    // #10816 added the unconditional "Supersession Drift (#10816)" lint right
    // after Corpus Lifecycle, and v1.1.0 M-13 added "Anti-echo corroboration (M-13)"
    // unconditionally after wake hub, so the sqlite count is 29.
    assert_eq!(report.sections.len(), 29);
    let names: Vec<&str> = report.sections.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "Configuration",
            SECTION_DEPLOYMENT_SHAPE_DETECTOR,
            SECTION_TRANSIT_ENCRYPTION,
            "Logging pipeline (#3651)",
            "Audit trail (#3975)",
            "Federation peer authorization",
            SECTION_FORENSIC_LOG,
            "Identity",
            SECTION_KEY_POSTURE,
            "Storage",
            "Index",
            "Embedding Space Census (#2167)",
            "Recall Index Coverage (#1964)",
            "Corpus Lifecycle (#1965)",
            sections_storage::SECTION_SUPERSESSION_DRIFT,
            SECTION_UNSTAMPED_OWNERS,
            "Recall",
            "Governance",
            SECTION_CORRUPT_GOVERNANCE,
            "Sync",
            "Webhook",
            "Capabilities",
            "Reflection Health",
            "Atomisation Curator",
            crate::cli::doctor::sections_housekeeping::SECTION_SWARM_GUARD_HOUSEKEEPING,
            "LLM Reachability (#1146)",
            "Embeddings Reachability (#1598)",
            crate::cli::doctor_wake_hub::SECTION_WAKE_HUB,
            crate::cli::doctor::probe::SECTION_M13_ANTI_ECHO,
        ]
    );
    let identity = find(&report, SECTION_IDENTITY);
    assert!(
        identity.facts.iter().any(|(k, _)| k == "signing"),
        "Identity section must report caller signing state: {:?}",
        identity.facts
    );
    assert!(
        identity.facts.iter().any(|(k, _)| k == "caller_agent_id"),
        "Identity section must report the caller agent id: {:?}",
        identity.facts
    );
    assert!(
        identity
            .facts
            .iter()
            .any(|(k, _)| k == "http_identity_mode"),
        "Identity section must report HTTP identity mode: {:?}",
        identity.facts
    );
}

// -------------------------------------------------------------------
// #1598 — Embeddings Reachability section
// -------------------------------------------------------------------

#[test]
fn local_run_empty_db_storage_section_is_info() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let storage = find(&report, "Storage");
    // Wave-1 S1: default non-sqlcipher standalone is plaintext at rest
    // → Storage WARNs. sqlcipher builds stay Info here.
    if crate::build_features::has_feature("sqlcipher") {
        assert_eq!(storage.severity, Severity::Info);
    } else {
        assert_eq!(storage.severity, Severity::Warning);
        assert!(
            fact(storage, "at_rest").contains("plaintext"),
            "S1 doctor WARN must name plaintext at_rest"
        );
    }
    assert_eq!(fact(storage, "total_memories"), "0");
    // Pre-P2 schema (current release) has no `embedding_dim` column —
    // `db::doctor_dim_violations` returns Ok(None), rendered as
    // "not_observed (pre-P2 schema)".
    let dim = fact(storage, "dim_violations");
    assert!(
        dim.contains("not_observed") || dim == "0",
        "unexpected dim_violations value: {dim}"
    );
}

/// v1.0.0 #3553 — plain `doctor` NAMES the durability posture. The test
/// process never sets `AI_MEMORY_DB_SYNCHRONOUS`, so the live pragma on
/// the read-only doctor connection must be the compiled `NORMAL`
/// (proving the read-only funnel mirrors the resolver — before #3553 it
/// answered SQLite's compiled `FULL`), the class is `local-only` with
/// per-checkpoint fsync, and under `standard` the section does NOT
/// escalate for it (NORMAL is inside the envelope as local-only).
#[test]
fn storage_section_names_synchronous_and_durability_class_3553() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let storage = find(&report, "Storage");
    assert_eq!(fact(storage, FACT_SYNCHRONOUS), "NORMAL");
    let resolved = fact(storage, FACT_SYNCHRONOUS_RESOLVED);
    assert!(resolved.starts_with("NORMAL ("), "{resolved}");
    assert!(resolved.contains("compiled default"), "{resolved}");
    assert_eq!(
        fact(storage, FACT_DURABILITY_CLASS),
        format!(
            "{} (fsync per-checkpoint)",
            crate::storage::DURABILITY_CLASS_LOCAL_ONLY
        )
    );
    assert!(
        fact(storage, FACT_RPO_ON_POWER_LOSS).contains("last WAL checkpoint"),
        "{}",
        fact(storage, FACT_RPO_ON_POWER_LOSS)
    );
    assert_ne!(
        storage.severity,
        Severity::Critical,
        "NORMAL under `standard` is inside the envelope: {:?}",
        storage.facts
    );
}

/// v1.0.0 #3553 — the escalation decision, exercised as a pure function
/// (no env mutation): a funnel disagreement is CRITICAL under any
/// posture; below-floor is CRITICAL only when a hardened / certified
/// posture is engaged and names the knob; NORMAL under `standard` is not
/// escalated. (A BOOTED asi-hard daemon cannot occupy the below-floor
/// state — `enforce_at_boot` pins FULL — but `doctor` is an observer and
/// must report a drifted process honestly.)
#[test]
fn synchronous_escalation_matrix_3553() {
    use crate::storage::SynchronousLevel as L;
    assert_eq!(synchronous_escalation(L::Normal, L::Normal, false), None);
    assert_eq!(synchronous_escalation(L::Full, L::Full, true), None);
    assert_eq!(synchronous_escalation(L::Extra, L::Extra, true), None);
    let below = synchronous_escalation(L::Normal, L::Normal, true).expect("critical");
    assert!(below.contains("below"), "{below}");
    assert!(
        below.contains(crate::storage::ENV_DB_SYNCHRONOUS),
        "{below}"
    );
    let drift = synchronous_escalation(L::Full, L::Normal, false).expect("critical");
    assert!(drift.contains("DISAGREES"), "{drift}");
    let drift_hard = synchronous_escalation(L::Normal, L::Full, true).expect("critical");
    assert!(drift_hard.contains("DISAGREES"), "{drift_hard}");
}

#[test]
fn local_run_with_seeded_memory_reports_total() {
    let env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-a", "title-1", "content one");
    seed_memory(&env.db_path, "ns-a", "title-2", "content two");
    seed_memory(&env.db_path, "ns-b", "title-3", "content three");
    let report = run_local_collect(&env.db_path);
    let storage = find(&report, "Storage");
    assert_eq!(fact(storage, "total_memories"), "3");
    // Tier breakdown — seed_memory inserts at tier=mid.
    let tier_mid = storage
        .facts
        .iter()
        .find(|(k, _)| k == "tier::mid")
        .map(|(_, v)| v.as_str());
    assert_eq!(tier_mid, Some("3"));
    // Namespace breakdown caps at 10 entries; 2 namespaces fit.
    let ns_a = storage
        .facts
        .iter()
        .find(|(k, _)| k == "ns::ns-a")
        .map(|(_, v)| v.as_str());
    let ns_b = storage
        .facts
        .iter()
        .find(|(k, _)| k == "ns::ns-b")
        .map(|(_, v)| v.as_str());
    assert_eq!(ns_a, Some("2"));
    assert_eq!(ns_b, Some("1"));
}

#[test]
fn local_run_index_section_reports_hnsw_estimate() {
    let env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns", "t1", "c1");
    let report = run_local_collect(&env.db_path);
    let index = find(&report, "Index");
    // seed_memory does not write an embedding so hnsw_size_estimate=0.
    assert_eq!(fact(index, "hnsw_size_estimate"), "0");
    // Cold-start estimate is rendered with two decimals.
    let cs = fact(index, "cold_start_rebuild_secs_estimate");
    assert!(
        cs.contains('.'),
        "cold_start_secs_estimate should be float-like, got {cs}"
    );
    assert_eq!(index.severity, Severity::Info);
}

#[test]
fn local_run_index_skips_writer_fts_check_on_read_only_3434() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let index = find(&report, "Index");
    assert_eq!(index.severity, Severity::Info);
    assert_eq!(fact(index, "fts_index_integrity"), FTS_INTEGRITY_READ_ONLY);
}

#[test]
fn local_run_recall_section_documents_pre_p3_state() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let recall = find(&report, "Recall");
    assert_eq!(recall.severity, Severity::Info);
    assert!(fact(recall, "recall_mode_distribution").contains("pre-P3"));
    assert!(fact(recall, "reranker_used_distribution").contains("pre-P3"));
    // Hint nudges the operator toward --remote for the live feed.
    assert!(fact(recall, "hint").contains("--remote"));
}

#[test]
fn local_run_capabilities_local_section_n_a() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let cap = find(&report, "Capabilities");
    assert_eq!(cap.severity, Severity::NotAvailable);
    assert!(fact(cap, "capabilities").contains("--remote"));
}

/// Helper: insert a memory with a specific `reflection_depth` directly.
#[test]
fn run_emits_json_when_json_flag_set() {
    let mut env = TestEnv::fresh();
    materialize_empty_schema(&env.db_path);
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let exit = run(
        &db_path,
        &DoctorArgs {
            remote: None,
            json: true,
            fail_on_warn: false,
            ..DoctorArgs::default()
        },
        &mut out,
    )
    .unwrap();
    // Healthy fresh DB → exit 0.
    assert_eq!(exit, 0);
    let s = env.stdout_str();
    let v: serde_json::Value = serde_json::from_str(s).expect("JSON output must parse");
    assert_eq!(v["mode"], "local");
    assert!(v["sections"].is_array());
    assert!(v["overall"].is_string());
}

#[test]
fn run_emits_text_by_default() {
    let mut env = TestEnv::fresh();
    materialize_empty_schema(&env.db_path);
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let exit = run(
        &db_path,
        &DoctorArgs {
            remote: None,
            json: false,
            fail_on_warn: false,
            ..DoctorArgs::default()
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0);
    let s = env.stdout_str();
    // Header + section labels.
    assert!(s.contains("ai-memory doctor — local mode"));
    if crate::build_features::has_feature("sqlcipher") {
        assert!(s.contains("[INFO] Storage"));
    } else {
        assert!(s.contains("[WARN] Storage"));
        assert!(s.contains("unencrypted at rest"));
    }
    assert!(s.contains("[INFO] Index"));
    assert!(s.contains("[N/A ] Capabilities"));
    // The label-prefixed fact key column is left-padded to 32 chars
    // (smoke check that the format string compiles).
    assert!(s.contains("total_memories"));
}

#[test]
fn run_returns_exit_2_on_critical() {
    let mut env = TestEnv::fresh();
    // Inject a 25h-old pending action → Governance CRIT → overall CRIT.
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
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let exit = run(
        &db_path,
        &DoctorArgs {
            remote: None,
            json: true,
            fail_on_warn: false,
            ..DoctorArgs::default()
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 2);
    // JSON overall is "critical".
    let v: serde_json::Value = serde_json::from_str(env.stdout_str()).unwrap();
    assert_eq!(v["overall"], "critical");
}

#[test]
fn run_warning_keeps_exit_0_without_fail_on_warn() {
    let mut env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO subscriptions \
             (id, url, events, created_at, dispatch_count, failure_count) \
             VALUES ('s1', 'https://x', '*', ?1, 10, 5)",
            params![now],
        )
        .unwrap();
    }
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let exit = run(
        &db_path,
        &DoctorArgs {
            remote: None,
            json: false,
            fail_on_warn: false,
            ..DoctorArgs::default()
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 0, "warning without --fail-on-warn must keep exit 0");
    assert!(env.stdout_str().contains("[WARN] Webhook"));
}

#[test]
fn run_warning_returns_exit_1_with_fail_on_warn() {
    let mut env = TestEnv::fresh();
    {
        let conn = crate::db::open(&env.db_path).unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO subscriptions \
             (id, url, events, created_at, dispatch_count, failure_count) \
             VALUES ('s1', 'https://x', '*', ?1, 10, 5)",
            params![now],
        )
        .unwrap();
    }
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let exit = run(
        &db_path,
        &DoctorArgs {
            remote: None,
            json: false,
            fail_on_warn: true,
            ..DoctorArgs::default()
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 1, "--fail-on-warn must promote warning to exit 1");
}

#[test]
fn run_critical_is_exit_2_even_without_fail_on_warn() {
    let mut env = TestEnv::fresh();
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
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let exit = run(
        &db_path,
        &DoctorArgs {
            remote: None,
            json: false,
            fail_on_warn: false,
            ..DoctorArgs::default()
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 2);
}

// -------------------------------------------------------------------
// run() — corrupt DB path: db::open() fails → CRITICAL Storage section.
// -------------------------------------------------------------------

#[test]
fn local_run_on_unopenable_db_preserves_independent_sections_3582() {
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("not-a-db.db");
    // Write garbage so SQLite refuses to open it.
    std::fs::write(&bad, b"this is not a sqlite database, it's just text").unwrap();
    let report = run_local_collect(&bad);
    // #3166 — Configuration always renders; #3147 — Identity still
    // renders (the keystore is independent of the database); #3582
    // peer authorization renders before the database open and Identity;
    // #3700 the deployment-shape detector renders second (the #3714
    // declared-shape section is absent under skip_config), with the
    // registry signal left `unobservable` because the store never opened;
    // #3705 the transit section renders third, with the webhook census
    // left `unobservable` for the same reason; #3651 the logging
    // pipeline renders fourth (it is independent of the database too);
    // #3975 the audit trail renders fifth, for the same reason.
    // Storage is the Critical failure.
    // #4199 — the forensic log section is filesystem-only and renders
    // before the database open too.
    assert_eq!(report.sections.len(), 10);
    assert_eq!(report.sections[0].name, "Configuration");
    assert_eq!(report.sections[1].name, SECTION_DEPLOYMENT_SHAPE_DETECTOR);
    assert_eq!(
        fact(&report.sections[1], "registered_agents"),
        "unobservable",
        "#3700: an unopened store is unobservable, never an empty registry"
    );
    assert_eq!(report.sections[2].name, SECTION_TRANSIT_ENCRYPTION);
    assert_eq!(
        fact(&report.sections[2], "webhook_plaintext_targets"),
        "unobservable",
        "#3705: an unopened store is unobservable, never zero plaintext targets"
    );
    assert_eq!(report.sections[3].name, "Logging pipeline (#3651)");
    assert_eq!(report.sections[4].name, "Audit trail (#3975)");
    assert_eq!(report.sections[5].name, "Federation peer authorization");
    assert_eq!(report.sections[6].name, SECTION_FORENSIC_LOG);
    assert_eq!(report.sections[7].name, SECTION_IDENTITY);
    // #3717 — the key posture is filesystem-only and renders even when
    // the database will not open.
    assert_eq!(report.sections[8].name, SECTION_KEY_POSTURE);
    let storage = &report.sections[9];
    assert_eq!(storage.name, "Storage");
    assert_eq!(storage.severity, Severity::Critical);
    // overall is computed from the sections; Storage is Critical.
    assert_eq!(report.overall, Severity::Critical);
    assert!(storage.note.as_ref().unwrap().contains("could not open"));
}

// -------------------------------------------------------------------
// #4199 / #4203 — forensic log section
// -------------------------------------------------------------------

#[test]
fn render_text_emits_section_note_when_present() {
    let r = mk_report(vec![ReportSection {
        name: "Sync".into(),
        severity: Severity::Critical,
        facts: vec![("max_skew_secs".into(), "9999".into())],
        note: Some("peer mesh is drifting".into()),
    }]);
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    render_text(&r, &mut out).unwrap();
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("[CRIT] Sync"));
    assert!(s.contains("note: peer mesh is drifting"));
    assert!(s.contains("max_skew_secs"));
    assert!(s.contains("9999"));
}

// -------------------------------------------------------------------
// Remote (--remote) mode — wiremock-driven HTTP fixtures
// -------------------------------------------------------------------

/// #4024 (vote 4d3ea1c5 item 3) — the Storage section reports the
/// `action_transition_nonces` row count: 0 on a fresh v101 database and the
/// real count once an identity is recorded.
#[test]
fn storage_section_reports_action_transition_nonce_count_4024() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("doctor-4024.db");
    let conn = crate::db::open(&path).expect("open");
    let fact_of = |c: &rusqlite::Connection| {
        section_storage(c, &path)
            .facts
            .into_iter()
            .find(|(k, _)| k == FACT_ACTION_TRANSITION_NONCES)
            .map(|(_, v)| v)
    };
    assert_eq!(fact_of(&conn).as_deref(), Some("0"), "fresh db: 0 rows");
    conn.execute(
        "INSERT INTO actions (id, namespace, kind, state, title, payload, priority, \
         vector_clock, metadata, created_at, updated_at) \
         VALUES ('a-4024', 'ns', 'k', 'pending', 't', '{}', 5, '{}', '{}', 1, 1)",
        [],
    )
    .expect("seed action");
    conn.execute(
        "INSERT INTO action_transition_nonces \
         (action_id, nonce, from_state, to_state, recorded_at, op_digest, claimed_by) \
         VALUES ('a-4024', x'01', 'pending', 'claimed', 1, x'02', 'ai:doctor')",
        [],
    )
    .expect("seed identity");
    assert_eq!(fact_of(&conn).as_deref(), Some("1"), "one identity row");
}

/// #3113 — a healthy, fully-migrated database reports its core relations
/// complete and does NOT raise the Storage section.
#[test]
fn storage_section_reports_core_relations_complete_on_a_healthy_db() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("doctor-3113-ok.db");
    let conn = crate::db::open(&path).expect("open");
    let section = section_storage(&conn, &path);
    assert!(
        section
            .facts
            .iter()
            .any(|(k, v)| k == FACT_CORE_RELATIONS && v.starts_with("complete")),
        "facts: {:?}",
        section.facts
    );
    assert_ne!(
        section.severity,
        Severity::Critical,
        "a healthy database must not raise Storage to Critical"
    );
}

/// Index section near-capacity arm: ≥95k embedded rows must WARN
/// with the MAX_ENTRIES note. The section only counts
/// `embedding IS NOT NULL`, so a minimal single-column table keeps
/// the fixture cheap (one recursive-CTE insert, no full schema).
/// #2167 §6 — the census section WARNs on a heterogeneous corpus and
/// reports the reembed-pending / unverified counts.
#[test]
fn embedding_space_census_warns_on_heterogeneous_corpus_2167() {
    let dir = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("doctor-census-2167");
    std::fs::create_dir_all(&dir).ok();
    let path = dir.join(format!("{}.db", uuid::Uuid::new_v4()));
    let conn = db::open(&path).expect("open db");

    // NOTE: deliberately does NOT touch the process-wide active-space
    // global (parallel lib tests share it) — the heterogeneity WARN fires
    // on `distinct_non_null > 1 OR any NULL` independent of the active fp,
    // and unverified NULL rows are always reembed-pending.
    let active = crate::embeddings::embedding_space_fingerprint("nomic-embed-text");
    let foreign = crate::embeddings::embedding_space_fingerprint("granite-embedding");

    let mk = |title: &str| crate::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "test".into(),
        title: title.into(),
        content: "body".into(),
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        version: 1,
        ..crate::models::Memory::default()
    };
    let a = db::insert(&conn, &mk("a")).unwrap();
    let f = db::insert(&conn, &mk("f")).unwrap();
    let n = db::insert(&conn, &mk("n")).unwrap();
    db::set_embedding(&conn, &a, &[1.0, 0.0, 0.0, 0.0], &active).unwrap();
    db::set_embedding(&conn, &f, &[0.0, 1.0, 0.0, 0.0], &foreign).unwrap();
    db::set_embedding(&conn, &n, &[0.0, 0.0, 1.0, 0.0], &active).unwrap();
    conn.execute(
        "UPDATE memories SET embedding_space = NULL WHERE id = ?1",
        rusqlite::params![n],
    )
    .unwrap();

    let section = section_embedding_space_census_2167(&conn);
    assert_eq!(
        section.severity,
        Severity::Warning,
        "2 distinct non-null spaces + 1 unverified row = heterogeneous"
    );
    let facts: std::collections::HashMap<_, _> = section.facts.iter().cloned().collect();
    assert_eq!(
        facts.get("distinct_non_null_spaces").map(String::as_str),
        Some("2")
    );
    assert_eq!(facts.get("unverified_rows").map(String::as_str), Some("1"));
    // The NULL (unverified) row is always reembed-pending regardless of the
    // active space; the note names the heal commands.
    assert_eq!(facts.get("reembed_pending").map(String::as_str), Some("1"));
    assert!(
        section
            .note
            .as_deref()
            .unwrap_or_default()
            .contains("reembed")
    );
}

#[test]
fn supersession_drift_section_warns_until_resolved_10816() {
    let dir = tempfile::Builder::new()
        .prefix("doc-drift-10816-")
        .tempdir()
        .expect("tempdir");
    let path = dir.path().join("mem.db");
    let conn = db::open(&path).expect("open db");
    let winner = crate::models::Memory {
        id: "w-doc".into(),
        namespace: "global".into(),
        title: "winner".into(),
        content: "canonical".into(),
        tier: crate::models::Tier::Long,
        priority: 5,
        confidence: 0.9,
        created_at: "2026-07-14T00:00:00+00:00".into(),
        updated_at: "2026-07-14T00:00:00+00:00".into(),
        ..crate::models::Memory::default()
    };
    let loser = crate::models::Memory {
        id: "l-doc".into(),
        namespace: "global".into(),
        title: "loser".into(),
        content: "stale".into(),
        tier: crate::models::Tier::Long,
        priority: 3,
        confidence: 0.9,
        created_at: "2026-07-14T00:00:00+00:00".into(),
        updated_at: "2026-07-14T00:00:00+00:00".into(),
        ..crate::models::Memory::default()
    };
    db::insert(&conn, &winner).unwrap();
    db::insert(&conn, &loser).unwrap();
    db::create_link(&conn, "w-doc", "l-doc", "supersedes").unwrap();

    let warn = sections_storage::section_supersession_drift_10816(&conn);
    assert_eq!(warn.severity, Severity::Warning);
    assert!(
        warn.facts
            .iter()
            .any(|(k, v)| k == "undemoted_supersedes_targets" && v == "1")
    );
    assert!(warn.facts.iter().any(|(k, _)| k == "drift[w-doc->l-doc]"));

    db::resolve_link_atomic(
        &conn,
        "w-doc",
        "l-doc",
        crate::models::ResolveMode::Demote,
        3600,
        86400,
    )
    .unwrap();
    let ok = sections_storage::section_supersession_drift_10816(&conn);
    assert_eq!(ok.severity, Severity::Info);
    assert!(
        ok.facts
            .iter()
            .any(|(k, v)| k == "undemoted_supersedes_targets" && v == "0")
    );
}
