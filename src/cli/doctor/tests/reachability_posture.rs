// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `ai-memory doctor` (reachability posture).

#![allow(clippy::too_many_lines, clippy::similar_names)]

use super::*;

#[test]
fn gpu_policy_warn_applies_only_to_local_backend_without_gpu_1598() {
    // ollama + no GPU → warn fires.
    assert!(gpu_policy_warn_applicable(
        crate::llm::BACKEND_OLLAMA,
        false
    ));
    // ollama + GPU present → no warn.
    assert!(!gpu_policy_warn_applicable(
        crate::llm::BACKEND_OLLAMA,
        true
    ));
    // API backends never trigger the warn, GPU or not.
    assert!(!gpu_policy_warn_applicable("openrouter", false));
    assert!(!gpu_policy_warn_applicable("openai-compatible", false));
    assert!(!gpu_policy_warn_applicable("openrouter", true));
}

#[test]
fn embeddings_reachability_section_present_with_provenance_facts_1598() {
    let env = TestEnv::fresh();
    let report = run_local_collect(&env.db_path);
    let emb = find(&report, SECTION_EMBEDDINGS_REACHABILITY);
    // Provenance facts are always present, regardless of whether
    // the probe ran (compiled-default short-circuits pre-probe).
    for key in [
        "backend",
        "model",
        "base_url",
        "config_source",
        "key_source",
    ] {
        assert!(
            emb.facts.iter().any(|(k, _)| k == key),
            "missing fact {key} in {:?}",
            emb.facts
        );
    }
    // The resolved key value itself must NEVER appear as a fact key.
    assert!(emb.facts.iter().all(|(k, _)| k != "api_key"));
}

#[test]
fn gpu_policy_warn_applicable_matrix_1598() {
    // API embed backend → never the GPU warn (GPU irrelevant).
    assert!(!gpu_policy_warn_applicable("openai", true));
    assert!(!gpu_policy_warn_applicable("openai", false));
    // ollama + no GPU → warn applies; ollama + GPU → no warn.
    assert!(gpu_policy_warn_applicable("ollama", false));
    assert!(!gpu_policy_warn_applicable("ollama", true));
}

/// #10124 R3-1: the red probe of the previous commit (an `EnvScope`
/// dropped after its guard) no longer compiles: rustc refuses it with
/// E0597 (`g` does not live long enough). A compile-fail body cannot sit
/// in a passing test, so this pin holds the property at the type level:
/// `bind` hands out a scope typed `EnvScope<'a>` for the guard borrow
/// `'a`. It stops compiling (E0107) if `EnvScope` loses its lifetime
/// parameter, the first step of re-opening the defect.
#[test]
fn envscope_is_bound_to_its_lock_guard_10124_r31() {
    fn bind<'a>(g: &'a EnvLockProof) -> EnvScope<'a> {
        EnvScope::set(g, &[("AI_MEMORY_R31_PROBE_10124", "1")])
    }
    let g = posture_env_lock();
    let scope = bind(&g);
    assert_eq!(
        std::env::var("AI_MEMORY_R31_PROBE_10124").as_deref(),
        Ok("1")
    );
    // S2: the scope holds THIS guard, not merely some lifetime. A mutant
    // that swaps the borrow for `PhantomData` (an unbound scope) has no
    // `_lock` reference to compare, so this stops compiling.
    assert!(std::ptr::eq(scope._lock, &g));
    drop(scope);
    assert!(std::env::var_os("AI_MEMORY_R31_PROBE_10124").is_none());
}

/// #10151 S1 (UNSAFE-04): `EnvScope` restores the process environment
/// exactly for every `pairs` input, including a key given twice and
/// `AI_MEMORY_NO_CONFIG` itself. Expected values are written out, never
/// computed from the scope under test.
#[test]
fn envscope_restores_exactly_for_repeated_and_no_config_keys_10151_s1() {
    const DUP_KEY: &str = "AI_MEMORY_S1_DUP_PROBE_10151";
    const NO_CONFIG: &str = "AI_MEMORY_NO_CONFIG";
    let g = posture_env_lock();

    // Case 1: a key given twice, unset before: unset after.
    assert!(std::env::var_os(DUP_KEY).is_none());
    {
        let _s = EnvScope::set(&g, &[(DUP_KEY, "a"), (DUP_KEY, "b")]);
        assert_eq!(std::env::var(DUP_KEY).as_deref(), Ok("b"));
    }
    assert_eq!(std::env::var_os(DUP_KEY), None, "duplicate key, unset case");

    // Case 2: a key given twice, set before: the original value after.
    // Driven via an outer `EnvScope` (no raw `set_var`/`remove_var` in the
    // test body, preserving Arm (d) baseline at 13/13).
    {
        let _outer = EnvScope::set(&g, &[(DUP_KEY, "orig")]);
        {
            let _s = EnvScope::set(&g, &[(DUP_KEY, "a"), (DUP_KEY, "b")]);
            assert_eq!(std::env::var(DUP_KEY).as_deref(), Ok("b"));
        }
        assert_eq!(
            std::env::var(DUP_KEY).as_deref(),
            Ok("orig"),
            "duplicate key, set case"
        );
    }
    assert_eq!(std::env::var_os(DUP_KEY), None, "outer scope cleanup");

    // Case 3: NO_CONFIG passed in `pairs`, in both the ambient starting
    // state and a known set starting state ("1" via outer `EnvScope`).
    let before = std::env::var_os(NO_CONFIG);
    {
        let _s = EnvScope::set(&g, &[(NO_CONFIG, "0")]);
        assert_eq!(std::env::var(NO_CONFIG).as_deref(), Ok("1"));
    }
    assert_eq!(
        std::env::var_os(NO_CONFIG),
        before,
        "NO_CONFIG in pairs, ambient start"
    );
    {
        let _outer = EnvScope::set(&g, &[]);
        assert_eq!(std::env::var(NO_CONFIG).as_deref(), Ok("1"));
        {
            let _s = EnvScope::set(&g, &[(NO_CONFIG, "0")]);
            assert_eq!(std::env::var(NO_CONFIG).as_deref(), Ok("1"));
        }
        assert_eq!(
            std::env::var(NO_CONFIG).as_deref(),
            Ok("1"),
            "NO_CONFIG in pairs, set start"
        );
    }
    assert_eq!(
        std::env::var_os(NO_CONFIG),
        before,
        "NO_CONFIG restored after outer scope"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn llm_reachability_compiled_default_is_info_1146() {
    let g = posture_env_lock();
    clear_llm_embed_env(&g);
    let _scope = EnvScope::set(&g, &[]);
    let section = tokio::task::spawn_blocking(|| section_llm_reachability_1146(None))
        .await
        .unwrap();
    assert_eq!(section.severity, Severity::Info);
    assert!(
        section
            .note
            .as_deref()
            .unwrap_or("")
            .contains("no operator LLM configuration"),
        "compiled-default note expected; got {:?}",
        section.note
    );
}

const SELECTOR_FIXTURE_KEY_7071: &str = "fixture-key-3860";

#[tokio::test(flavor = "multi_thread")]
async fn llm_reachability_selector_gate_blocks_credentials_3860() {
    const EXACT_TEST: &str = "cli::doctor::tests::reachability_posture::llm_reachability_selector_gate_blocks_credentials_3860";
    const CHILD_ROLE: &str = "AI_MEMORY_TEST_DOCTOR_SELECTOR_7071";
    if std::env::var(CHILD_ROLE).as_deref() != Ok("child") {
        let sandbox = crate::test_support::TestSandbox::new();
        let output =
            crate::test_support::SandboxedTestChild::new("doctor::selector_gate_7071", &sandbox)
                .args(["--exact", EXACT_TEST, "--test-threads=1", "--nocapture"])
                .env("AI_MEMORY_LLM_API_KEY", SELECTOR_FIXTURE_KEY_7071)
                .env(CHILD_ROLE, "child")
                .run_bounded(
                    crate::test_support::TEST_CHILD_TIMEOUT,
                    "doctor::selector_gate_7071",
                )
                .expect("spawn selector test child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "selector child failed:\n{stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("1 passed") && !stdout.contains("0 passed"),
            "selector child must run exactly one test:\n{stdout}"
        );
        return;
    }

    // Positive contamination control: the delayed request actually reaches
    // the next pooled fixture. Exact-process isolation makes reuse
    // deterministic even when the surrounding library suite is parallel.
    let mut delayed = delayed_selector_connection_7071().await;
    let pooled = wiremock::MockServer::start().await;
    finish_delayed_selector_request_7071(&mut delayed).await;
    assert_eq!(
        pooled.received_requests().await.unwrap().len(),
        1,
        "the adversarial client must contaminate a pooled fixture"
    );
    drop(pooled);
    assert_selector_gate_cases_7071().await;
}

async fn delayed_selector_connection_7071() -> tokio::net::TcpStream {
    let previous = wiremock::MockServer::start().await;
    let connection = tokio::net::TcpStream::connect(previous.address())
        .await
        .expect("connect to previous pooled fixture");
    drop(previous);
    connection
}

async fn finish_delayed_selector_request_7071(connection: &mut tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const REQUEST: &[u8] =
        b"GET /foreign-request-7071 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
    let response = tokio::time::timeout(RESPONSE_TIMEOUT, async {
        connection
            .write_all(REQUEST)
            .await
            .expect("write delayed request");
        let mut response = Vec::new();
        connection
            .read_to_end(&mut response)
            .await
            .expect("read delayed response");
        response
    })
    .await
    .expect("delayed request completes before counts are checked");
    assert!(
        response.starts_with(b"HTTP/1.1 404"),
        "delayed request was served"
    );
}

async fn assert_selector_gate_cases_7071() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for (backend, explicit_url, allowed) in [
        ("opena1", false, false),
        ("opena1", true, false),
        (crate::llm::BACKEND_OPENAI_COMPATIBLE, false, false),
        (crate::llm::BACKEND_OPENAI_COMPATIBLE, true, true),
        (crate::llm::BACKEND_VLLM, true, true),
    ] {
        let mut delayed = delayed_selector_connection_7071().await;
        // Own the listener: a pooled socket can deliver an old fixture's
        // delayed request into a new fixture's counts (#7071).
        let server = MockServer::builder().start().await;
        finish_delayed_selector_request_7071(&mut delayed).await;
        Mock::given(method("GET"))
            .and(path("/models"))
            .and(header("authorization", "Bearer fixture-key-3860"))
            .respond_with(ResponseTemplate::new(200))
            .expect(u64::from(allowed))
            .mount(&server)
            .await;
        // The exact-test child receives its fixture environment at spawn:
        // no process-env writes or blocking locks across await (UNSAFE-01/04,
        // CONCURRENCY-20).
        let resolved = crate::config::AppConfig::default().resolve_llm(
            Some(backend),
            Some("fixture-model"),
            explicit_url.then_some(server.uri()).as_deref(),
        );
        assert!(
            resolved.api_key() == Some(SELECTOR_FIXTURE_KEY_7071),
            "resolved api_key must match selector fixture"
        );
        if !explicit_url {
            assert!(resolved.base_url.is_empty());
        }
        let section = tokio::task::spawn_blocking(move || {
            section_llm_reachability_from_resolved(&resolved, None)
        })
        .await
        .unwrap();
        assert_eq!(
            section.severity,
            if allowed {
                Severity::Info
            } else {
                Severity::Critical
            }
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            requests.len(),
            usize::from(allowed),
            "all requests: backend={backend}, explicit_url={explicit_url}, allowed={allowed}"
        );
        if !allowed {
            let reason = if backend == crate::llm::BACKEND_OPENAI_COMPATIBLE {
                "no default URL"
            } else {
                "not a recognized backend alias"
            };
            assert!(section.note.as_deref().unwrap().contains(reason));
            assert!(!section.facts.iter().any(|(key, _)| key == "probe_url"));
        }
        server.verify().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn llm_reachability_probe_arms_1146() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    for (code, want) in [
        (200u16, Severity::Info),
        (401, Severity::Warning),
        (503, Severity::Warning),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/models"))
            .respond_with(ResponseTemplate::new(code))
            .mount(&server)
            .await;
        let uri = server.uri();
        let section = {
            let g = posture_env_lock();
            clear_llm_embed_env(&g);
            let _scope = EnvScope::set(
                &g,
                &[
                    ("AI_MEMORY_LLM_BACKEND", "openai-compatible"),
                    ("AI_MEMORY_LLM_BASE_URL", &uri),
                    ("AI_MEMORY_LLM_API_KEY", "probe-key"),
                    ("AI_MEMORY_LLM_MODEL", "probe-model"),
                ],
            );
            tokio::task::spawn_blocking(|| section_llm_reachability_1146(None))
                .await
                .unwrap()
        };
        assert_eq!(section.severity, want, "LLM probe status {code}");
        assert_eq!(fact(&section, "http_status"), code.to_string());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn embeddings_reachability_compiled_default_is_info_1598() {
    let g = posture_env_lock();
    clear_llm_embed_env(&g);
    let _scope = EnvScope::set(&g, &[]);
    let section = tokio::task::spawn_blocking(|| section_embeddings_reachability_1598(None))
        .await
        .unwrap();
    assert_eq!(section.severity, Severity::Info);
    assert!(
        section
            .note
            .as_deref()
            .unwrap_or("")
            .contains("no operator embeddings configuration"),
        "compiled-default note expected; got {:?}",
        section.note
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn embeddings_reachability_api_probe_arms_1598() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    for (code, want) in [
        (200u16, Severity::Info),
        (401, Severity::Warning),
        (500, Severity::Warning),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/embeddings"))
            .respond_with(
                ResponseTemplate::new(code).set_body_json(serde_json::json!({"data": []})),
            )
            .mount(&server)
            .await;
        let uri = server.uri();
        let section = {
            let g = posture_env_lock();
            clear_llm_embed_env(&g);
            let _scope = EnvScope::set(
                &g,
                &[
                    ("AI_MEMORY_EMBED_BACKEND", "openai-compatible"),
                    ("AI_MEMORY_EMBED_BASE_URL", &uri),
                    ("AI_MEMORY_EMBED_API_KEY", "probe-key"),
                    ("AI_MEMORY_EMBED_MODEL", "probe-embed-model"),
                ],
            );
            tokio::task::spawn_blocking(|| section_embeddings_reachability_1598(None))
                .await
                .unwrap()
        };
        assert_eq!(section.severity, want, "embed probe status {code}");
        assert_eq!(fact(&section, "http_status"), code.to_string());
    }
}

// ---------------------------------------------------------------
// v1.0.0 §5.3 — `doctor --posture enterprise-federation`.
// Isolated via the crate-wide `test_env_lock` (a module-local lock
// would only serialise within THIS module — the posture env vars
// are shared with `enterprise_federation_posture::tests` and
// `security_profile::tests`, see the #2159 lesson documented there).
// The reachability tests above take the same lock (#10124 N1).
// ---------------------------------------------------------------

fn posture_env_lock()
-> crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard<'static> {
    crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire()
}

#[test]
fn run_posture_unrecognised_name_exits_2() {
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_posture("not-a-real-posture", false, None, &mut out).unwrap();
    assert_eq!(exit, 2);
    let stderr_str = String::from_utf8(stderr).unwrap();
    assert!(stderr_str.contains("not-a-real-posture"));
    assert!(stderr_str.contains("enterprise-federation"));
}

/// v1.0.0 #3553 — `doctor --posture` with a store path reads the live
/// `PRAGMA synchronous` on its OWN read-only connection and the row
/// reports that the live value AGREES with the resolved level; a missing
/// store is reported on stderr and the row says "not observed" instead
/// of inventing a green. Env-only otherwise (bare env → still exit 2).
#[test]
fn run_posture_reports_live_synchronous_from_the_store_3553() {
    if crate::config::run_env_isolated_child_or_spawn(
        "cli::doctor::tests::reachability_posture::run_posture_reports_live_synchronous_from_the_store_3553",
    ) {
        return;
    }
    let _g = posture_env_lock();
    let _env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::PostureEnv::bare(&_g);

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("posture-3553.db");
    drop(crate::db::open(&path).expect("create"));

    let row_for = |db: Option<&Path>| -> (serde_json::Value, String) {
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let exit = run_posture(
            crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION,
            true,
            db,
            &mut out,
        )
        .unwrap();
        assert_eq!(exit, 2, "a bare env must still exit non-zero");
        let v: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let row = v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| {
                c["control"]
                    .as_str()
                    .unwrap()
                    .starts_with("PRAGMA synchronous")
            })
            .cloned()
            .expect("synchronous row present");
        (row, String::from_utf8(stderr).unwrap())
    };

    let (row, stderr) = row_for(Some(&path));
    assert_eq!(row["pass"], false, "bare env resolves NORMAL: {row}");
    let actual = row["actual"].as_str().unwrap();
    assert!(actual.starts_with("NORMAL"), "{actual}");
    assert!(
        actual.contains("agrees"),
        "live read must corroborate: {actual}"
    );
    assert!(
        !stderr.contains("not observed"),
        "the output must not contain the forbidden text"
    );

    let missing = tmp.path().join("no-such.db");
    let (row, stderr) = row_for(Some(&missing));
    assert!(
        row["actual"].as_str().unwrap().contains("not observed"),
        "{row}"
    );
    assert!(stderr.contains("not observed"), "{stderr}");
    assert!(!missing.exists(), "must not create the missing store");
}

/// A near-empty environment (no `AI_MEMORY_SECURITY_PROFILE`, no
/// federation config) must FAIL, exit non-zero, and the report must
/// NAME the missing controls (§5.4(2) "exits non-zero on any
/// deviation" + the task's "FAILS naming the missing control").
/// Every individual check's exact per-requirement PASS/FAIL logic
/// is exhaustively pinned by `enterprise_federation_posture::tests`
/// (one test per missing requirement) — this test proves the
/// `doctor --posture` DISPATCH surfaces that verdict correctly.
#[test]
fn run_posture_enterprise_federation_fails_on_bare_env_naming_missing_controls() {
    if crate::config::run_env_isolated_child_or_spawn(
        "cli::doctor::tests::reachability_posture::run_posture_enterprise_federation_fails_on_bare_env_naming_missing_controls",
    ) {
        return;
    }
    let _g = posture_env_lock();
    let _env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::PostureEnv::bare(&_g);

    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_posture(
        crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION,
        true,
        None,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 2, "a bare env must exit non-zero (§5.4(2))");

    let v: serde_json::Value =
        serde_json::from_slice(&stdout).expect("--posture --json must emit parseable JSON");
    assert_eq!(v["pass"], false);
    let checks = v["checks"].as_array().expect("checks array");
    assert!(!checks.is_empty());
    let asi_hard_row = checks
        .iter()
        .find(|c| c["control"] == "AI_MEMORY_SECURITY_PROFILE")
        .expect("asi-hard-engaged check must be present");
    assert_eq!(asi_hard_row["pass"], false);
    assert!(
        asi_hard_row["remediation"]
            .as_str()
            .unwrap()
            .contains("asi-hard"),
        "remediation must name the exact fix: {asi_hard_row}"
    );
    let trust_domain_row = checks
        .iter()
        .find(|c| c["control"] == crate::federation::identity::trust_bundle::TRUST_DOMAIN_ENV)
        .expect("trust-domain check must be present");
    assert_eq!(trust_domain_row["pass"], false);
    assert!(
        trust_domain_row["remediation"]
            .as_str()
            .unwrap()
            .contains("AI_MEMORY_FED_TRUST_DOMAIN")
    );
    // #2911 item 1: doctor --posture must FAIL when the boot-refusal
    // env is unset — that is the whole self-attestation check.
    let boot_gate_row = checks
        .iter()
        .find(|c| {
            c["control"]
                == crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE
        })
        .expect("boot-refusal self-attestation check must be present");
    assert_eq!(boot_gate_row["pass"], false);
    assert_eq!(
        checks.len(),
        crate::enterprise_federation_posture::ENTERPRISE_FEDERATION_CHECK_COUNT
    );
}

/// Text (non-JSON) renderer of `doctor --posture`. The JSON tests
/// above never enter the `else` arm that prints `[FAIL]` / `fix:` /
/// `overall: FAIL`. After #3267 grew this file, Per-Module Coverage
/// on #3239 measured 89.87% < the 90% floor; this pins the operator
/// path so the floor holds (TEST-01/02, ERRORS-24).
#[test]
fn run_posture_enterprise_federation_text_report_names_fail_and_fix() {
    if crate::config::run_env_isolated_child_or_spawn(
        "cli::doctor::tests::reachability_posture::run_posture_enterprise_federation_text_report_names_fail_and_fix",
    ) {
        return;
    }
    let _g = posture_env_lock();
    let _env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::PostureEnv::bare(&_g);

    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_posture(
        crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION,
        false,
        None,
        &mut out,
    )
    .unwrap();
    assert_eq!(exit, 2, "a bare env must exit non-zero (§5.4(2))");
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(
        stdout_str.contains("[FAIL]"),
        "text report must name FAIL rows: {stdout_str}"
    );
    assert!(
        stdout_str.contains("fix:"),
        "text report must carry remediation: {stdout_str}"
    );
    assert!(
        stdout_str.contains("overall: FAIL"),
        "text report must close with overall FAIL: {stdout_str}"
    );
    drop(stderr);
}

/// PASSES on a fully-hardened env (asi-hard engaged + every
/// federation-specific §5.3 addition satisfied). Skips only the
/// at-rest-encryption row when this test binary was not compiled
/// with `--features sqlcipher` — that row's own FAIL-vs-PASS
/// disposition on both build legs is pinned by
/// `enterprise_federation_posture::tests::fully_hardened_env_passes_every_check_except_possibly_sqlcipher_build`.
#[test]
fn run_posture_enterprise_federation_passes_on_fully_hardened_env() {
    if crate::config::run_env_isolated_child_or_spawn(
        "cli::doctor::tests::reachability_posture::run_posture_enterprise_federation_passes_on_fully_hardened_env",
    ) {
        return;
    }
    let _g = posture_env_lock();
    // #10121 — the ONE hardened fixture (check #23's anchor key included).
    let _env =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::PostureEnv::fully_hardened(
            &_g,
        );

    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let exit = run_posture(
        crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION,
        true,
        None,
        &mut out,
    )
    .unwrap();

    let v: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let checks = v["checks"].as_array().expect("checks array");
    let sqlcipher_compiled = crate::build_features::has_feature("sqlcipher");
    for c in checks {
        let is_sqlcipher_row = c["control"] == crate::encryption::ENV_ENCRYPT_AT_REST;
        if is_sqlcipher_row && !sqlcipher_compiled {
            assert_eq!(c["pass"], false, "row: {c}");
        } else {
            assert_eq!(c["pass"], true, "row: {c}");
        }
    }
    assert_eq!(v["pass"], sqlcipher_compiled);
    assert_eq!(exit, i32::from(!sqlcipher_compiled) * 2);

    drop(stderr);
}
