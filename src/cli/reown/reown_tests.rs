// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn temp_db() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::Builder::new()
        .prefix("reown-cli-")
        .tempdir()
        .expect("tempdir");
    let path = dir.path().join("test.db");
    drop(crate::db::open(&path).expect("init db"));
    (dir, path)
}

fn seed(path: &Path, title: &str, ns: &str, agent_id: &str) {
    seed_with(path, title, ns, serde_json::json!({ "agent_id": agent_id }));
}

/// #3694 — an UNSTAMPED row (no `agent_id` key at all), the class the
/// bare default must adopt.
fn seed_unstamped(path: &Path, title: &str, ns: &str) {
    seed_with(path, title, ns, serde_json::json!({}));
}

fn seed_with(path: &Path, title: &str, ns: &str, metadata: serde_json::Value) {
    let conn = crate::db::open(path).expect("open");
    let now = chrono::Utc::now().to_rfc3339();
    let mem = crate::models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: crate::models::Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("content {title}"),
        tags: Vec::new(),
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    crate::storage::insert(&conn, &mem).expect("insert");
}

/// The bare invocation: a scope and a target, NO selection flag.
fn bare_args(ns: &str, to: &str) -> ReownArgs {
    ReownArgs {
        namespace: Some(ns.to_string()),
        all_namespaces: false,
        to: to.to_string(),
        dry_run: false,
        claim_unowned: false,
        only_unowned: false,
        take_owned: false,
        yes: false,
        store_url: None,
        json: false,
        signing_key_file: None,
    }
}

fn owner_of(path: &Path, title: &str) -> Option<String> {
    let conn = crate::db::open(path).expect("open");
    conn.query_row(
        "SELECT json_extract(metadata, '$.agent_id') FROM memories WHERE title = ?1",
        [title],
        |row| row.get(0),
    )
    .expect("owner")
}

fn run_capture(path: &Path, args: &ReownArgs) -> (Result<i32>, String) {
    let mut buf_out = Vec::<u8>::new();
    let mut buf_err = Vec::<u8>::new();
    let code = {
        let mut out = CliOutput::from_std(&mut buf_out, &mut buf_err);
        run(path, args, Some("ai:operator"), &mut out)
    };
    (code, String::from_utf8(buf_out).expect("utf-8"))
}

/// The explicit seizing path still rewrites and reports counts; since
/// #3694 it needs `--take-owned --yes` (this test used the bare default
/// when the default WAS the seizing selection).
#[test]
fn cli_reown_rewrites_and_reports_counts() {
    let (_dir, path) = temp_db();
    seed(&path, "a", "claim-ns", "alice");
    seed(&path, "b", "claim-ns", "alice");
    seed(&path, "c", "other-ns", "alice");

    let mut args = bare_args("claim-ns", "bob");
    args.take_owned = true;
    args.yes = true;
    args.json = true;
    let (code, s) = run_capture(&path, &args);
    assert_eq!(code.expect("run"), 0);
    assert!(s.contains("\"matched\": 2"), "got: {s}");
    assert!(s.contains("\"rewritten\": 2"), "got: {s}");
    assert!(s.contains("\"dry_run\": false"), "got: {s}");
    // #3694 — the SET, not only the count: both rows are named with the
    // owner they were taken from.
    let report: crate::storage::ReownReport = serde_json::from_str(&s).expect("report json");
    assert_eq!(report.owners.get("alice"), Some(&2));
    assert_eq!(report.changes.len(), 2);
    assert!(
        report
            .changes
            .iter()
            .all(|c| c.from.as_deref() == Some("alice")),
        "{report:?}"
    );
    assert_eq!(report.changes_omitted, 0);
}

/// #3694 P1 — the DEFAULT is the narrowest action. One owned row (alice)
/// and one unstamped row; the bare command adopts the unstamped row
/// (presence) and leaves the owned row exactly where it was (absence).
/// Fails on the pre-#3694 tree, where the bare command SEIZED the owned
/// row and skipped the unstamped one.
#[test]
fn cli_reown_bare_default_adopts_unowned_and_never_touches_owned_3694() {
    let (_dir, path) = temp_db();
    seed(&path, "owned1", "ns-3694", "alice");
    seed_unstamped(&path, "u1", "ns-3694");

    let mut args = bare_args("ns-3694", "bob");
    args.json = true;
    let (code, s) = run_capture(&path, &args);
    assert_eq!(code.expect("bare default runs"), 0);
    let report: crate::storage::ReownReport = serde_json::from_str(&s).expect("report json");
    assert_eq!(report.select, crate::storage::ReownSelect::OnlyUnowned);
    assert_eq!(report.matched, 1, "{report:?}");
    assert_eq!(report.rewritten, 1, "{report:?}");
    assert_eq!(
        owner_of(&path, "owned1").as_deref(),
        Some("alice"),
        "#3694: the bare default must NEVER touch a row that has an owner"
    );
    assert_eq!(
        owner_of(&path, "u1").as_deref(),
        Some("bob"),
        "#3694: the bare default must adopt the unstamped row"
    );
    assert!(
        report.owners.is_empty(),
        "no row was taken from an owner: {report:?}"
    );
    assert_eq!(report.changes.len(), 1);
    assert_eq!(report.changes[0].from, None, "{report:?}");
}

/// #3694 P2 — the seizing path is explicit and confirmed. Without `--yes`
/// it refuses, naming the count and the owner it would take, and writes
/// nothing (the refusal control); with `--yes` it moves the row and the
/// report names it with the owner it came from (the allowed path).
#[test]
fn cli_reown_take_owned_refuses_without_yes_and_names_owners_3694() {
    let (_dir, path) = temp_db();
    seed(&path, "owned1", "ns-3694", "alice");
    seed_unstamped(&path, "u1", "ns-3694");

    let mut args = bare_args("ns-3694", "bob");
    args.take_owned = true;
    let (code, _s) = run_capture(&path, &args);
    let err = code.expect_err("--take-owned without --yes must refuse");
    let text = format!("{err:#}");
    assert!(text.contains("refusing to take 1 row(s)"), "{text}");
    assert!(text.contains("from 1 owner(s)"), "{text}");
    assert!(
        text.contains("alice (1)"),
        "the refusal must NAME the owner: {text}"
    );
    assert!(text.contains("--yes"), "{text}");
    assert_eq!(
        owner_of(&path, "owned1").as_deref(),
        Some("alice"),
        "refusal wrote nothing"
    );
    assert_eq!(owner_of(&path, "u1"), None, "refusal wrote nothing");

    args.yes = true;
    args.json = true;
    let (code, s) = run_capture(&path, &args);
    assert_eq!(code.expect("confirmed take runs"), 0);
    let report: crate::storage::ReownReport = serde_json::from_str(&s).expect("report json");
    assert_eq!(report.select, crate::storage::ReownSelect::Owned);
    assert_eq!(report.rewritten, 1, "{report:?}");
    assert_eq!(report.owners.get("alice"), Some(&1), "{report:?}");
    assert_eq!(report.changes.len(), 1);
    assert_eq!(report.changes[0].from.as_deref(), Some("alice"));
    assert_eq!(owner_of(&path, "owned1").as_deref(), Some("bob"));
    assert_eq!(
        owner_of(&path, "u1"),
        None,
        "--take-owned never adopts the unstamped row"
    );
}

/// #3694 P3 — `--claim-unowned` is a hard error naming the replacements,
/// and it writes nothing (both rows unchanged).
#[test]
fn cli_reown_claim_unowned_is_a_hard_error_naming_replacements_3694() {
    let (_dir, path) = temp_db();
    seed(&path, "owned1", "ns-3694", "alice");
    seed_unstamped(&path, "u1", "ns-3694");
    let mut args = bare_args("ns-3694", "bob");
    args.claim_unowned = true;
    let (code, _s) = run_capture(&path, &args);
    let err = code.expect_err("--claim-unowned must be a hard error");
    let text = format!("{err:#}");
    assert!(text.contains("--claim-unowned was removed"), "{text}");
    assert!(
        text.contains("--only-unowned"),
        "must name the narrow replacement: {text}"
    );
    assert!(
        text.contains("--take-owned --yes"),
        "must name the seizing replacement: {text}"
    );
    assert_eq!(owner_of(&path, "owned1").as_deref(), Some("alice"));
    assert_eq!(owner_of(&path, "u1"), None);
}

/// #3694 — the human report prints what changed and from whom, with the
/// per-owner count, on the dry run and on the live run.
#[test]
fn cli_reown_human_report_names_the_set_3694() {
    let (_dir, path) = temp_db();
    seed(&path, "owned1", "ns-3694", "alice");
    seed(&path, "owned2", "ns-3694", "carol");
    let mut args = bare_args("ns-3694", "bob");
    args.take_owned = true;
    args.dry_run = true;
    let (code, s) = run_capture(&path, &args);
    assert_eq!(code.expect("dry run"), 0);
    assert!(
        s.contains(
            "would reown 2 row(s) in ns-3694 to bob (select: owned); from alice (1), carol (1)"
        ),
        "got: {s}"
    );
    assert!(s.contains("<- alice"), "got: {s}");
    assert!(s.contains("<- carol"), "got: {s}");
    assert!(
        !s.contains("not listed"),
        "under the cap nothing is omitted"
    );
}

#[test]
fn cli_reown_refuses_an_anonymous_operator_3124() {
    let err = resolve_operator(Some("anonymous:pid-1-abcd1234")).expect_err("refused");
    assert!(format!("{err}").contains("anonymous operator"), "{err}");
    assert_eq!(
        resolve_operator(Some("ai:operator")).expect("ok"),
        "ai:operator"
    );
}

#[test]
fn cli_reown_flags_map_to_the_selection_3124() {
    use clap::Parser as _;
    #[derive(clap::Parser)]
    struct Wrap {
        #[command(flatten)]
        args: ReownArgs,
    }
    let parse = |argv: &[&str]| Wrap::try_parse_from(argv).map(|w| w.args);
    // #3694 — the bare command is the NARROW action.
    let a = parse(&["x", "--namespace", "n", "--to", "b"]).expect("default");
    assert_eq!(a.select(), crate::storage::ReownSelect::OnlyUnowned);
    assert!(a.validate().is_ok());
    assert!(!a.needs_confirmation());
    let a = parse(&["x", "--all-namespaces", "--to", "b", "--only-unowned"]).expect("only");
    assert_eq!(a.select(), crate::storage::ReownSelect::OnlyUnowned);
    assert!(a.namespace().is_none());
    // #3694 — the seizing selection is explicit, and it needs --yes.
    let a = parse(&["x", "--namespace", "n", "--to", "b", "--take-owned"]).expect("take");
    assert_eq!(a.select(), crate::storage::ReownSelect::Owned);
    assert!(a.needs_confirmation());
    let a = parse(&["x", "--all-namespaces", "--to", "b", "--take-owned"]).expect("take all");
    assert!(
        a.needs_confirmation(),
        "--all-namespaces --take-owned needs --yes (P4)"
    );
    let a = parse(&[
        "x",
        "--all-namespaces",
        "--to",
        "b",
        "--take-owned",
        "--yes",
    ])
    .expect("confirmed");
    assert!(!a.needs_confirmation());
    let a = parse(&[
        "x",
        "--namespace",
        "n",
        "--to",
        "b",
        "--take-owned",
        "--dry-run",
    ])
    .expect("dry");
    assert!(
        !a.needs_confirmation(),
        "a dry run writes nothing, so it needs no confirmation"
    );
    // #3694 — the removed flag still parses (so the error is OURS, not
    // clap's generic one) and is refused by validate(), never mapped.
    let a = parse(&["x", "--namespace", "n", "--to", "b", "--claim-unowned"]).expect("parses");
    let err = a.validate().expect_err("hard error");
    assert!(
        format!("{err}").contains("--claim-unowned was removed"),
        "{err}"
    );
    assert!(parse(&["x", "--to", "b"]).is_err(), "a scope is required");
    assert!(
        parse(&["x", "--namespace", "n", "--all-namespaces", "--to", "b"]).is_err(),
        "--namespace conflicts with --all-namespaces"
    );
    assert!(
        parse(&[
            "x",
            "--namespace",
            "n",
            "--to",
            "b",
            "--take-owned",
            "--only-unowned"
        ])
        .is_err(),
        "--take-owned conflicts with --only-unowned"
    );
}

#[test]
fn cli_reown_dry_run_human_text() {
    let (_dir, path) = temp_db();
    seed(&path, "a", "claim-ns", "alice");
    // #3694 — the owned row is in scope only for the explicit seizing
    // selection; the bare default plans 0 rows here.
    let mut args = bare_args("claim-ns", "bob");
    args.dry_run = true;
    args.take_owned = true;
    let (code, s) = run_capture(&path, &args);
    assert_eq!(code.expect("run"), 0);
    assert!(s.contains("would reown 1 row(s)"), "got: {s}");
    assert!(s.contains("select: owned"), "got: {s}");
    let (code, s) = run_capture(&path, &bare_args("claim-ns", "bob"));
    assert_eq!(code.expect("run"), 0);
    assert!(
        s.contains("reowned 0 of 0 row(s)"),
        "bare default leaves the owned row: {s}"
    );
    assert!(s.contains("select: only_unowned"), "got: {s}");
}

#[test]
fn cli_reown_parses_signing_key_file_flag_10801() {
    use clap::Parser as _;
    #[derive(clap::Parser)]
    struct Wrap {
        #[command(flatten)]
        args: ReownArgs,
    }
    let bare = Wrap::try_parse_from(["x", "--namespace", "n", "--to", "b"])
        .expect("parses bare")
        .args;
    assert_eq!(bare.signing_key_file, None);
    let with_key = Wrap::try_parse_from([
        "x",
        "--namespace",
        "n",
        "--to",
        "b",
        "--signing-key-file",
        "/var/empty/reown.key",
    ])
    .expect("parses with signing key file")
    .args;
    assert_eq!(
        with_key.signing_key_file,
        Some(std::path::PathBuf::from("/var/empty/reown.key"))
    );
}
