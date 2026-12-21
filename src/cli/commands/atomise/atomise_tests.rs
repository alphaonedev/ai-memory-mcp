use super::*;

#[test]
fn exit_code_maps_every_variant() {
    assert_eq!(exit_code(&AtomiseError::NotFound), 2);
    assert_eq!(exit_code(&AtomiseError::TierLocked), 3);
    assert_eq!(exit_code(&AtomiseError::CuratorFailed("x".into())), 4);
    assert_eq!(exit_code(&AtomiseError::GovernanceRefused("x".into())), 5);
    assert_eq!(exit_code(&AtomiseError::SourceTooSmall), 1);
    assert_eq!(exit_code(&AtomiseError::DbError("x".into())), 6);
    assert_eq!(exit_code(&AtomiseError::SignerError("x".into())), 6);
    assert_eq!(
        exit_code(&AtomiseError::AlreadyAtomised {
            source_id: "s".into(),
            existing_atom_ids: vec!["a".into()]
        }),
        1
    );
    // ARCH-5 (FX-6) — distinct exit code so operators wrapping the
    // CLI can disambiguate the recursive-primitive refusal from
    // curator / governance / DB failures.
    assert_eq!(
        exit_code(&AtomiseError::DepthExceeded {
            attempted: 4,
            cap: crate::atomisation::MAX_ATOMISATION_DEPTH,
        }),
        7
    );
}

#[test]
fn error_slug_maps_every_variant() {
    assert_eq!(error_slug(&AtomiseError::NotFound), "not_found");
    assert_eq!(error_slug(&AtomiseError::TierLocked), "tier_locked");
    assert_eq!(
        error_slug(&AtomiseError::CuratorFailed("x".into())),
        "curator_failed"
    );
    // v0.7.0 #1103 — uppercase tag matches the MCP wire shape
    // (`GOVERNANCE_REFUSED: <reason>` per
    // `src/mcp/tools/store/mod.rs`) + the HTTP `code` field
    // (`{"code":"GOVERNANCE_REFUSED",...}` per
    // `src/handlers/create.rs`). Pre-#1103 the CLI slug was
    // lowercase and diverged from the other two surfaces.
    assert_eq!(
        error_slug(&AtomiseError::GovernanceRefused("x".into())),
        "GOVERNANCE_REFUSED"
    );
    assert_eq!(
        error_slug(&AtomiseError::SourceTooSmall),
        "source_too_small"
    );
    assert_eq!(error_slug(&AtomiseError::DbError("x".into())), "db_error");
    assert_eq!(
        error_slug(&AtomiseError::SignerError("x".into())),
        "signer_error"
    );
    assert_eq!(
        error_slug(&AtomiseError::AlreadyAtomised {
            source_id: "s".into(),
            existing_atom_ids: vec!["a".into()]
        }),
        "already_atomised"
    );
    // ARCH-5 (FX-6) — SCREAMING_SNAKE_CASE slug to match the
    // existing `REFLECTION_DEPTH_EXCEEDED` / `SYNTHESIS_DEPTH_EXCEEDED`
    // family. Stable wire shape pinned across MCP / HTTP / CLI.
    assert_eq!(
        error_slug(&AtomiseError::DepthExceeded {
            attempted: 4,
            cap: crate::atomisation::MAX_ATOMISATION_DEPTH,
        }),
        "ATOMISATION_DEPTH_EXCEEDED"
    );
}

#[test]
fn human_error_message_tier_locked_carries_upgrade_hint() {
    let msg = human_error_message(&AtomiseError::TierLocked, "src");
    assert!(msg.contains("requires smart tier"));
    assert!(msg.contains("keyword"));
    assert!(msg.contains("Upgrade your deployment"));
    assert!(!msg.contains("memory_atomise"), "MCP tool");
}

#[test]
fn human_error_message_not_found_carries_source_id() {
    let msg = human_error_message(&AtomiseError::NotFound, "src-123");
    assert!(msg.contains("src-123"), "got: {msg}");
    assert!(msg.contains("not found"));
}

#[test]
fn human_error_message_already_atomised_lists_existing_ids() {
    let err = AtomiseError::AlreadyAtomised {
        source_id: "src-9".into(),
        existing_atom_ids: vec!["a1".into(), "a2".into(), "a3".into()],
    };
    let msg = human_error_message(&err, "src-9");
    assert!(msg.contains("src-9"));
    assert!(msg.contains("3 atoms"));
    assert!(msg.contains("--force"));
    assert!(msg.contains("a1, a2, a3"));
}

#[test]
fn human_error_message_source_too_small_carries_source_id() {
    let msg = human_error_message(&AtomiseError::SourceTooSmall, "src-x");
    assert!(msg.contains("src-x"));
    assert!(msg.contains("--max-atom-tokens"), "got: {msg}");
    assert!(!msg.contains("max_atom_tokens"), "MCP param");
}

#[test]
fn human_error_message_curator_failed_carries_detail() {
    let msg = human_error_message(&AtomiseError::CuratorFailed("ollama down".into()), "src");
    assert!(msg.contains("ollama down"));
    assert!(msg.contains("Ollama"));
}

#[test]
fn human_error_message_governance_refused_carries_detail() {
    let msg = human_error_message(
        &AtomiseError::GovernanceRefused("atom[2]: policy".into()),
        "src",
    );
    assert!(msg.contains("policy"));
    assert!(msg.contains("atom[2]"));
}

#[test]
fn human_error_message_signer_error_and_db_error_carry_detail() {
    // Drives uncovered lines 184-185 in `human_error_message`.
    let sig = human_error_message(&AtomiseError::SignerError("key revoked".into()), "src");
    assert!(sig.starts_with("Signer error:"));
    assert!(sig.contains("key revoked"));
    let db = human_error_message(&AtomiseError::DbError("disk full".into()), "src");
    assert!(db.starts_with("Database error:"));
    assert!(db.contains("disk full"));
}

#[test]
fn run_wrapper_delegates_to_run_with_curator_keyword_tier_short_circuits() {
    // Drives the bare `run` function (line 220-228) plus the
    // TierLocked early-out at the CLI layer (line 252-254) by
    // passing an explicit `tier = "keyword"` config.
    use crate::config::AppConfig;
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let args = AtomiseArgs {
        memory_id: "src-id".to_string(),
        max_atom_tokens: 100,
        force: false,
        json: false,
        quiet: false,
    };
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("atomise-cli.db");
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let code = run(&db_path, &args, &cfg, None, &mut out).unwrap();
    // TierLocked is exit_code 3.
    assert_eq!(code, 3);
    let s = String::from_utf8(stderr).unwrap();
    assert!(
        s.contains("requires smart tier") || s.contains("tier"),
        "got stderr: {s}",
    );
}

#[test]
fn build_cli_atomiser_keyword_tier_degrades_without_fallback_3496() {
    let mut cfg = AppConfig::default();
    cfg.tier = Some("keyword".to_string());
    let dir = tempfile::tempdir().unwrap();

    let atomiser = build_cli_atomiser(&cfg, &dir.path().join("atomise.db"), "ai:3496");

    assert!(
        atomiser.is_none(),
        "keyword tier has no curator, so auto-atomise must degrade without constructing a fallback"
    );
}

#[test]
fn build_cli_atomiser_builder_error_degrades_without_fallback_3497() {
    let mut cfg = AppConfig::default();
    cfg.tier = Some("smart".to_string());
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("atomise.db");
    let calls = std::cell::Cell::new(0);

    let atomiser = build_cli_atomiser_with(&cfg, &db_path, "ai:3497", |tier, path| {
        calls.set(calls.get() + 1);
        assert_eq!(tier, FeatureTier::Smart);
        assert_eq!(path, db_path);
        Err("injected offline curator refusal".to_string())
    });

    assert_eq!(calls.get(), 1, "the curator builder must run exactly once");
    assert!(
        atomiser.is_none(),
        "a curator-builder error must degrade without constructing a heuristic fallback"
    );
}

#[test]
fn build_cli_atomiser_smart_tier_builds_offline_curator_3496() {
    let mut cfg = AppConfig::default();
    cfg.tier = Some("smart".to_string());
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("atomise.db");
    let calls = std::cell::Cell::new(0);

    let atomiser = build_cli_atomiser_with(&cfg, &db_path, "ai:3497", |tier, path| {
        calls.set(calls.get() + 1);
        assert_eq!(tier, FeatureTier::Smart);
        assert_eq!(path, db_path);

        let client = OllamaClient::new_openai_compatible(
            "http://127.0.0.1:1/v1",
            crate::llm::LOCAL_SERVER_MODEL_PLACEHOLDER,
            "not-a-real-key",
        )
        .expect("explicit offline OpenAI-compatible client must build");
        let model = client.model_name().to_string();
        Ok((Box::new(LlmCurator::new(client)), model))
    });

    assert_eq!(calls.get(), 1, "the curator builder must run exactly once");
    assert!(
        atomiser.is_some(),
        "smart tier with an offline-buildable vLLM client must construct the curator"
    );
}

#[test]
fn error_details_already_atomised_carries_payload() {
    let err = AtomiseError::AlreadyAtomised {
        source_id: "s".into(),
        existing_atom_ids: vec!["a".into(), "b".into()],
    };
    let det = error_details(&err).expect("details populated");
    assert_eq!(det["existing_atom_ids"][0].as_str().unwrap(), "a");
    assert_eq!(det["existing_atom_count"].as_i64().unwrap(), 2);
}

#[test]
fn error_details_other_variants_are_none() {
    assert!(error_details(&AtomiseError::NotFound).is_none());
    assert!(error_details(&AtomiseError::TierLocked).is_none());
    assert!(error_details(&AtomiseError::SourceTooSmall).is_none());
    assert!(error_details(&AtomiseError::CuratorFailed("x".into())).is_none());
}

#[test]
fn emit_error_writes_human_message_to_stderr() {
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let code = emit_error(&AtomiseError::NotFound, "src-xyz", false, &mut out).unwrap();
    assert_eq!(code, 2);
    assert!(stdout.is_empty());
    let s = String::from_utf8(stderr).unwrap();
    assert!(s.contains("src-xyz"));
    assert!(s.contains("not found"));
}

#[test]
fn emit_error_writes_json_envelope_to_stderr() {
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let err = AtomiseError::AlreadyAtomised {
        source_id: "src-1".into(),
        existing_atom_ids: vec!["a".into(), "b".into()],
    };
    let code = emit_error(&err, "src-1", true, &mut out).unwrap();
    assert_eq!(code, 1);
    let s = String::from_utf8(stderr).unwrap();
    let v: serde_json::Value = serde_json::from_str(s.trim()).unwrap();
    assert_eq!(v["error"], "already_atomised");
    assert_eq!(v["exit_code"], 1);
    assert_eq!(v["source_id"], "src-1");
    assert_eq!(v["details"]["existing_atom_count"], 2);
}

#[test]
fn emit_success_writes_human_summary_to_stdout() {
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let r = crate::atomisation::AtomiseResult {
        source_id: "src-1".into(),
        atom_ids: vec!["a1".into(), "a2".into()],
        atom_count: 2,
        archived_at: "2026-05-14T00:00:00Z".into(),
    };
    let code = emit_success(&r, false, &mut out).unwrap();
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let s = String::from_utf8(stdout).unwrap();
    assert!(s.contains("src-1"));
    assert!(s.contains("2 atoms"));
    assert!(s.contains("2026-05-14T00:00:00Z"));
    assert!(s.contains("a1, a2"));
}

#[test]
fn emit_success_writes_json_envelope_to_stdout() {
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let r = crate::atomisation::AtomiseResult {
        source_id: "src-1".into(),
        atom_ids: vec!["a1".into(), "a2".into()],
        atom_count: 2,
        archived_at: "2026-05-14T00:00:00Z".into(),
    };
    let code = emit_success(&r, true, &mut out).unwrap();
    assert_eq!(code, 0);
    assert!(stderr.is_empty());
    let s = String::from_utf8(stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(s.trim()).unwrap();
    assert_eq!(v["source_id"], "src-1");
    assert_eq!(v["atom_count"], 2);
    assert_eq!(v["atom_ids"][0], "a1");
    assert_eq!(v["archived_at"], "2026-05-14T00:00:00Z");
}

// -----------------------------------------------------------------
// v1.0.0 #3458 — end-to-end `run_with_curator` coverage.
//
// Prior to these tests the CLI `atomise` verb's live entry point was
// exercised ONLY by `run_wrapper_delegates_..._keyword_tier_short_circuits`
// above, which returns at the tier gate before opening a DB or
// building a curator. The whole non-keyword body — the
// `curator_override` Some branch, the best-effort keypair load, the
// `atomise_sync` Ok arm feeding `emit_success`, and the `db::open` /
// `atomise_sync` Err arms feeding `emit_error` — was uncovered,
// which is the residual the e35ce473 batch left below the 90 floor.
// The `curator_override` test seam lets these run with a
// deterministic mock and no live LLM (the same seam the integration
// suite uses), so the coverage lands without a network dependency.
// -----------------------------------------------------------------

/// A deterministic curator that decomposes any input into two fixed
/// atoms — the CLI-side analogue of the integration suite's
/// `StatelessTwoAtomCurator`.
struct TwoAtomMock;
impl Curator for TwoAtomMock {
    fn decompose(
        &self,
        _body: &str,
        _max_atom_tokens: u32,
        _max_retries: u32,
    ) -> std::result::Result<
        Vec<crate::atomisation::curator::Atom>,
        crate::atomisation::curator::CuratorError,
    > {
        Ok(vec![
            crate::atomisation::curator::Atom {
                text: "Deployments must pass health checks before promotion.".to_string(),
            },
            crate::atomisation::curator::Atom {
                text: "A failed canary rolls back within thirty seconds.".to_string(),
            },
        ])
    }
}

/// A curator that MUST NOT be reached — the error-path tests bail
/// before decomposition, so a call here is a test-contract breach.
struct NeverCalledMock;
impl Curator for NeverCalledMock {
    fn decompose(
        &self,
        _body: &str,
        _max_atom_tokens: u32,
        _max_retries: u32,
    ) -> std::result::Result<
        Vec<crate::atomisation::curator::Atom>,
        crate::atomisation::curator::CuratorError,
    > {
        panic!("#3458: curator must not be called on an error path");
    }
}

fn seed_source_memory(db_path: &std::path::Path, source_id: &str) {
    let conn = crate::db::open(db_path).expect("open + init schema");
    let mem = crate::models::Memory {
        id: source_id.to_string(),
        tier: crate::models::Tier::Long,
        namespace: "atomise-cli-3458".to_string(),
        title: format!("atomise-cli-source-{source_id}"),
        // Body must exceed `max_atom_tokens` (20 below) or the
        // substrate short-circuits with "already at or under
        // --max-atom-tokens. No atomisation needed." — the source is
        // deliberately several sentences so it clears that gate and
        // reaches the (mock) curator.
        content: "First, every deployment must pass its full health-check suite before it \
                  is promoted to the production fleet. Second, a canary that fails any check \
                  is rolled back automatically within thirty seconds of the failure being \
                  observed. Third, the rollback restores the prior known-good revision and \
                  re-runs the same health checks against it before traffic resumes. Fourth, \
                  the operator is paged with the failing check, the revision, and the \
                  rollback outcome so the incident is fully attributable after the fact."
            .to_string(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        metadata: serde_json::json!({ "agent_id": "ai:test-3458" }),
        ..Default::default()
    };
    crate::db::insert(&conn, &mem).expect("seed source memory");
}

fn smart_cfg() -> AppConfig {
    let mut cfg = AppConfig::default();
    cfg.tier = Some("smart".to_string());
    cfg
}

/// SUCCESS: a seeded source + an injected mock curator drives the
/// full happy path — `curator_override` Some branch, keypair load,
/// `atomise_sync` Ok, and the human `emit_success` summary — and
/// returns exit code 0.
#[test]
fn run_with_curator_success_path_atomises_and_emits_3458() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("atomise-success.db");
    let source_id = uuid::Uuid::new_v4().to_string();
    seed_source_memory(&db_path, &source_id);

    let cfg = smart_cfg();
    let args = AtomiseArgs {
        memory_id: source_id.clone(),
        max_atom_tokens: 20,
        force: false,
        json: false,
        quiet: false,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let code = run_with_curator(
        &db_path,
        &args,
        &cfg,
        Some("ai:test-3458"),
        &mut out,
        Some(Box::new(TwoAtomMock)),
    )
    .expect("run_with_curator success path returns Ok");
    assert_eq!(
        code,
        0,
        "#3458: success exit code is 0; stderr={}",
        String::from_utf8_lossy(&stderr)
    );
    let s = String::from_utf8(stdout).unwrap();
    assert!(
        s.contains("Atomised memory") && s.contains(&source_id),
        "#3458: emit_success human summary names the source; got: {s}"
    );
}

/// SUCCESS (JSON): same happy path with `--json`, covering the JSON
/// arm of `emit_success` through the live verb rather than the
/// direct `emit_success` unit test above.
#[test]
fn run_with_curator_success_json_envelope_3458() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("atomise-success-json.db");
    let source_id = uuid::Uuid::new_v4().to_string();
    seed_source_memory(&db_path, &source_id);

    let cfg = smart_cfg();
    let args = AtomiseArgs {
        memory_id: source_id.clone(),
        max_atom_tokens: 20,
        force: false,
        json: true,
        quiet: false,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let code = run_with_curator(
        &db_path,
        &args,
        &cfg,
        Some("ai:test-3458"),
        &mut out,
        Some(Box::new(TwoAtomMock)),
    )
    .expect("run_with_curator json success returns Ok");
    assert_eq!(code, 0);
    let s = String::from_utf8(stdout).unwrap();
    let v: serde_json::Value =
        serde_json::from_str(s.trim()).expect("#3458: success envelope is JSON");
    assert_eq!(v["source_id"], source_id);
    assert_eq!(v["atom_count"], 2);
}

/// ERROR: a valid smart-tier config + injected curator, but the
/// named source does not exist, so `atomise_sync` returns `NotFound`
/// and the verb routes through `emit_error` with the NotFound exit
/// code. The curator is never reached.
#[test]
fn run_with_curator_missing_source_maps_to_notfound_3458() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("atomise-missing.db");
    // Initialise the schema but seed NO source row.
    drop(crate::db::open(&db_path).expect("open + init schema"));

    let cfg = smart_cfg();
    let args = AtomiseArgs {
        memory_id: uuid::Uuid::new_v4().to_string(),
        max_atom_tokens: 100,
        force: false,
        json: false,
        quiet: false,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let code = run_with_curator(
        &db_path,
        &args,
        &cfg,
        Some("ai:test-3458"),
        &mut out,
        Some(Box::new(NeverCalledMock)),
    )
    .expect("run_with_curator returns Ok even on an atomise NotFound");
    assert_eq!(
        code,
        exit_code(&AtomiseError::NotFound),
        "#3458: a missing source maps to the NotFound exit code"
    );
    assert!(
        !String::from_utf8(stderr).unwrap().is_empty(),
        "#3458: the refusal is written to stderr"
    );
}

/// ERROR: the DB cannot be opened (its parent directory does not
/// exist), so the verb routes through the `db::open` Err arm into
/// `emit_error` with the DbError exit code, before any curator work.
#[test]
fn run_with_curator_unopenable_db_maps_to_db_error_3458() {
    let dir = tempfile::tempdir().unwrap();
    // Parent subdir is absent, so sqlite cannot create the file.
    let db_path = dir.path().join("missing-parent").join("x.db");

    let cfg = smart_cfg();
    let args = AtomiseArgs {
        memory_id: "src-id".to_string(),
        max_atom_tokens: 100,
        force: false,
        json: false,
        quiet: false,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput {
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let code = run_with_curator(
        &db_path,
        &args,
        &cfg,
        Some("ai:test-3458"),
        &mut out,
        Some(Box::new(NeverCalledMock)),
    )
    .expect("run_with_curator returns Ok even on a db-open failure");
    assert_eq!(
        code,
        exit_code(&AtomiseError::DbError(String::new())),
        "#3458: an unopenable db maps to the DbError exit code"
    );
    assert!(
        !String::from_utf8(stderr).unwrap().is_empty(),
        "#3458: the db-open failure is reported on stderr"
    );
}

#[test]
fn human_error_message_covers_depth_exceeded() {
    let msg = human_error_message(
        &AtomiseError::DepthExceeded {
            attempted: 5,
            cap: 4,
        },
        "mem-depth",
    );
    assert!(msg.contains("depth 5"));
    assert!(msg.contains("max_atomisation_depth 4"));
}

#[test]
fn build_cli_atomiser_with_keyword_and_err_return_none() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("a.db");

    // Keyword tier short-circuits before invoking the curator builder.
    let mut kw_cfg = AppConfig::default();
    kw_cfg.tier = Some("keyword".to_string());
    let called = std::cell::Cell::new(false);
    assert!(
        build_cli_atomiser_with(&kw_cfg, &db_path, "ai:test", |_, _| {
            called.set(true);
            Err("should not run".to_string())
        })
        .is_none()
    );
    assert!(!called.get());

    // Smart tier + builder Err degrades cleanly to None.
    let mut smart_cfg = AppConfig::default();
    smart_cfg.tier = Some("smart".to_string());
    assert!(
        build_cli_atomiser_with(&smart_cfg, &db_path, "ai:test", |_, _| {
            Err("no curator".to_string())
        })
        .is_none()
    );
}

#[test]
fn run_with_curator_reports_invalid_agent_id_and_emit_success_write_error() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("a.db");
    let cfg = smart_cfg();
    let args = AtomiseArgs {
        memory_id: "mem-bad-agent".to_string(),
        max_atom_tokens: 20,
        force: false,
        json: false,
        quiet: false,
    };
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = run_with_curator(
        &db_path,
        &args,
        &cfg,
        Some("bad agent id with spaces"),
        &mut CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
        Some(Box::new(NeverCalledMock)),
    )
    .expect("invalid agent id returns Ok(exit_code)");
    assert_eq!(code, exit_code(&AtomiseError::DbError(String::new())));
    assert!(String::from_utf8_lossy(&stderr).contains("agent_id"));

    struct FailingWriter;
    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }
    let r = crate::atomisation::AtomiseResult {
        source_id: "src-1".into(),
        atom_ids: vec!["a1".into()],
        atom_count: 1,
        archived_at: "2026-05-14T00:00:00Z".into(),
    };
    let mut fail_out = FailingWriter;
    let mut ok_err = Vec::new();
    assert!(
        emit_success(
            &r,
            false,
            &mut CliOutput {
                stdout: &mut fail_out,
                stderr: &mut ok_err,
            },
        )
        .is_err()
    );
}
