// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Remote (`--remote`) doctor probe and URL-redaction unit tests.

use super::*;

async fn run_remote_in_blocking(url: String, db_path: PathBuf) -> Report {
    tokio::task::spawn_blocking(move || {
        let mut r = run_remote(&url, &db_path, &RemoteAuth::default());
        r.compute_overall();
        r
    })
    .await
    .unwrap()
}

use std::path::PathBuf;

// ---- #2815 — doctor --remote transport auth -------------------------

/// The certified posture gates on `X-API-Key`. Pre-#2815 `doctor
/// --remote` had no way to present one, so the probe 401'd and every
/// section rendered `critical` — a certified Postgres deployment had NO
/// working first-party doctor path. The mock below only answers a
/// request that carries the header, so a regression re-breaks this test.
#[tokio::test(flavor = "multi_thread")]
async fn remote_presents_api_key_header_2815() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .and(header(crate::HEADER_API_KEY, "s3cret-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "schema_version": "2",
            "feature_tier": "keyword",
            "features": { "recall_mode_active": "keyword_only" }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/stats"))
        .and(header(crate::HEADER_API_KEY, "s3cret-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"total": 7})))
        .mount(&server)
        .await;

    let env = TestEnv::fresh();
    let url = server.uri();
    let db_path = env.db_path.clone();
    let report = tokio::task::spawn_blocking(move || {
        let auth = RemoteAuth {
            api_key: Some("s3cret-token".to_string()),
            ..RemoteAuth::default()
        };
        let mut r = run_remote(&url, &db_path, &auth);
        r.compute_overall();
        r
    })
    .await
    .expect("join");

    let cap = find(&report, "Capabilities");
    assert_ne!(
        cap.severity,
        Severity::Critical,
        "an api-key-gated daemon must be reachable: {cap:?}"
    );
    assert_eq!(fact(cap, "schema_version"), "2");
    assert_eq!(fact(find(&report, "Storage"), "total_memories"), "7");
}

/// Without the key the SAME daemon is unreachable — proving the header,
/// not something else, is what made the test above pass.
#[tokio::test(flavor = "multi_thread")]
async fn remote_without_api_key_stays_critical_2815() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .and(header(crate::HEADER_API_KEY, "s3cret-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;

    let env = TestEnv::fresh();
    let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
    let cap = find(&report, "Capabilities");
    assert_eq!(cap.severity, Severity::Critical);
    assert!(
        cap.note
            .as_deref()
            .unwrap_or_default()
            .contains("could not reach"),
        "must fail LOUD, naming the URL: {cap:?}"
    );
}

#[test]
fn api_key_file_wins_over_argv_key_2815() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let key_path = dir.path().join("api.key");
    // A trailing newline is the common shape of a key file.
    std::fs::write(&key_path, "from-file\n").expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 test api-key file");
    }
    let args = DoctorArgs {
        api_key: Some("from-argv".to_string()),
        api_key_file: Some(key_path),
        ..DoctorArgs::default()
    };
    assert_eq!(
        resolve_doctor_api_key(&args).expect("resolve"),
        Some("from-file".to_string())
    );
}

#[test]
fn api_key_file_missing_or_empty_fails_loud_2815() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let missing = DoctorArgs {
        api_key_file: Some(dir.path().join("nope.key")),
        ..DoctorArgs::default()
    };
    // A silent fallback to "no api key" would surface as an opaque
    // unreachable-daemon `critical` instead of naming the real fault.
    assert!(resolve_doctor_api_key(&missing).is_err());

    let empty_path = dir.path().join("empty.key");
    std::fs::write(&empty_path, "   \n").expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&empty_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 empty api-key file");
    }
    let empty = DoctorArgs {
        api_key_file: Some(empty_path),
        ..DoctorArgs::default()
    };
    assert!(resolve_doctor_api_key(&empty).is_err());
}

#[test]
fn no_transport_flags_resolves_to_no_api_key_2815() {
    // The secure default is unchanged: with no flags the client is the
    // pre-#2815 one.
    assert_eq!(
        resolve_doctor_api_key(&DoctorArgs::default()).expect("resolve"),
        None
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_section_capabilities_parses_v2_fields() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "schema_version": "2",
            "feature_tier": "smart",
            "features": {
                "recall_mode_active": "hybrid",
                "reranker_active": "cross_encoder"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/stats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total": 42,
            "expiring_soon": 1,
            "links_count": 3
        })))
        .mount(&server)
        .await;

    let env = TestEnv::fresh();
    let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
    assert_eq!(report.mode, "remote");
    assert!(report.source.starts_with(&server.uri()));
    // Sections: 7 total — Capabilities, Recall, Storage, Index, Governance, Sync, Webhook.
    assert_eq!(report.sections.len(), 7);

    let cap = find(&report, "Capabilities");
    assert_eq!(cap.severity, Severity::Info);
    assert_eq!(fact(cap, "schema_version"), "2");
    assert_eq!(fact(cap, "recall_mode_active"), "hybrid");
    assert_eq!(fact(cap, "reranker_active"), "cross_encoder");

    let recall = find(&report, "Recall");
    assert_eq!(fact(recall, "active_recall_mode"), "hybrid");
    assert_eq!(fact(recall, "active_reranker"), "cross_encoder");

    let storage = find(&report, "Storage");
    assert_eq!(fact(storage, "total_memories"), "42");
    assert_eq!(fact(storage, "expiring_within_1h"), "1");
    assert_eq!(fact(storage, "links"), "3");

    // Raw-SQL sections must be NotAvailable in remote mode.
    for raw in ["Index", "Governance", "Sync", "Webhook"] {
        let s = find(&report, raw);
        assert_eq!(s.severity, Severity::NotAvailable);
        assert!(fact(s, "hint").contains("--db mode"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_capabilities_silent_degrade_warns_on_capable_tier() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "schema_version": "2",
            "feature_tier": "semantic",
            "features": {
                "recall_mode_active": "keyword_only",
                "reranker_active": "none"
            }
        })))
        .mount(&server)
        .await;
    // /api/v1/stats not mocked → 404 → Storage carries an error fact
    // but no severity bump (severity stays Info per the code path).
    let env = TestEnv::fresh();
    let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
    let cap = find(&report, "Capabilities");
    assert_eq!(cap.severity, Severity::Warning);
    assert!(cap.note.as_ref().unwrap().contains("silent degradation"));
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_capabilities_degraded_on_keyword_tier_does_not_warn() {
    // recall_mode=degraded but feature_tier=keyword → no silent-degrade
    // (keyword tier was never expected to run hybrid in the first place).
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "schema_version": "2",
            "feature_tier": "keyword",
            "features": {
                "recall_mode_active": "keyword_only",
                "reranker_active": "none"
            }
        })))
        .mount(&server)
        .await;
    let env = TestEnv::fresh();
    let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
    let cap = find(&report, "Capabilities");
    assert_eq!(cap.severity, Severity::Info);
    assert!(cap.note.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_capabilities_unreachable_endpoint_is_critical() {
    // Reserve a free port and immediately drop the listener so the
    // connection refusal is deterministic. Doctor's HTTP timeout is
    // 5s; the kernel rejects almost immediately so the test stays
    // well under the per-test timeout.
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = format!("http://127.0.0.1:{port}");

    let env = TestEnv::fresh();
    let report = run_remote_in_blocking(url, env.db_path.clone()).await;
    let cap = find(&report, "Capabilities");
    assert_eq!(cap.severity, Severity::Critical);
    assert!(cap.note.as_ref().unwrap().contains("could not reach"));
    assert_eq!(report.overall, Severity::Critical);
}

/// #6586 canaries: a `--remote` URL's userinfo and query are credential
/// channels and must reach no doctor sink.
const REMOTE_USER_CANARY_6586: &str = "REMOTEUSERCANARY6586";

const REMOTE_PASS_CANARY_6586: &str = "REMOTEPASSCANARY6586";

const REMOTE_QUERY_CANARY_6586: &str = "REMOTEQUERYCANARY6586";

/// Every string a doctor report carries (source, notes, facts), joined.
fn report_strings_6586(report: &Report) -> String {
    let mut all = vec![report.source.clone()];
    for s in &report.sections {
        all.extend(s.note.clone());
        for (k, v) in &s.facts {
            all.push(format!("{k}={v}"));
        }
    }
    all.join("\n")
}

fn assert_no_remote_canary_6586(report: &Report) {
    let all = report_strings_6586(report);
    for (case_idx, canary) in [
        REMOTE_USER_CANARY_6586,
        REMOTE_PASS_CANARY_6586,
        REMOTE_QUERY_CANARY_6586,
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !all.contains(canary),
            "#6586: remote canary #{case_idx} reached a doctor sink"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_unreachable_note_and_source_never_render_credentials_6586() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = format!(
        "http://{REMOTE_USER_CANARY_6586}:{REMOTE_PASS_CANARY_6586}@127.0.0.1:{port}/p\
         ?token={REMOTE_QUERY_CANARY_6586}"
    );

    let env = TestEnv::fresh();
    let report = run_remote_in_blocking(url, env.db_path.clone()).await;
    let cap = find(&report, "Capabilities");
    assert_eq!(cap.severity, Severity::Critical);
    assert_eq!(
        cap.note.as_deref(),
        Some(format!("could not reach http://127.0.0.1:{port}/p").as_str())
    );
    assert_eq!(
        report.source,
        format!(
            "http://127.0.0.1:{port}/p (local db reference: {})",
            env.db_path.display()
        )
    );
    assert_no_remote_canary_6586(&report);
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_http_error_fact_never_renders_credentials_6586() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let origin = server.uri();
    let host_port = origin.trim_start_matches("http://");
    let url = format!("http://{REMOTE_USER_CANARY_6586}:{REMOTE_PASS_CANARY_6586}@{host_port}");

    let env = TestEnv::fresh();
    let report = run_remote_in_blocking(url, env.db_path.clone()).await;
    let cap = find(&report, "Capabilities");
    assert_eq!(cap.severity, Severity::Critical);
    let error = cap
        .facts
        .iter()
        .find(|(k, _)| k == "error")
        .map(|(_, v)| v.as_str());
    assert_eq!(
        error,
        Some(format!("HTTP 500 Internal Server Error from {origin}/api/v1/capabilities").as_str())
    );
    assert_eq!(
        cap.note.as_deref(),
        Some(format!("could not reach {origin}/api/v1/capabilities").as_str())
    );
    assert_no_remote_canary_6586(&report);
}

#[test]
fn remote_url_display_strips_every_credential_channel_6586() {
    let cases = [
        ("https://peer.example:8443/m", "https://peer.example:8443/m"),
        (
            "https://REMOTEUSERCANARY6586:REMOTEPASSCANARY6586@peer.example/m",
            "https://peer.example/m",
        ),
        (
            "https://peer.example/m?token=REMOTEQUERYCANARY6586",
            "https://peer.example/m",
        ),
        (
            "https://peer.example/m#REMOTEQUERYCANARY6586",
            "https://peer.example/m",
        ),
        // #6096 ambiguous authority: the parsed host is credential bytes.
        (
            "http://REMOTEUSERCANARY6586@REMOTEPASSCANARY6586/x@real.example/",
            "http://<redacted-authority>",
        ),
    ];
    for (case_idx, (input, expected)) in cases.iter().enumerate() {
        assert_eq!(
            remote_url_display(input),
            *expected,
            "#6586 remote_url_display case #{case_idx}"
        );
    }
}

/// Canary carried by the edge rows; only the documented path-token row
/// may render it (a peer path is operator config, #3675).
const REMOTE_EDGE_CANARY_8180: &str = "REMOTECANARY8180";

/// #8180 / #9307 X-5 - `(input, exact remote_url_display rendering)`:
/// IPv6, percent-encoded userinfo, `@` and `:` in the password, no
/// scheme (`user:pass@host`), scp-like, empty, whitespace, a path token
/// and an opaque `word:REST`.
const REMOTE_URL_EDGE_ROWS_8180: &[(&str, &str)] = &[
    ("https://[::1]:8443/m", "https://[::1]:8443/m"),
    (
        "https://u:REMOTECANARY8180@[::1]:8443/m",
        "https://[::1]:8443/m",
    ),
    (
        "https://u%40x:p%3AREMOTECANARY8180@peer.example/m",
        "https://peer.example/m",
    ),
    (
        "https://u:p@REMOTECANARY8180@peer.example/m",
        "https://peer.example/m",
    ),
    (
        "https://u:p:REMOTECANARY8180@peer.example/m",
        "https://peer.example/m",
    ),
    (
        "svc:REMOTECANARY8180@peer.example:8080/m",
        "<no scheme>://<unparseable>",
    ),
    (
        "git@peer.example:REMOTECANARY8180.git",
        "<no scheme>://<unparseable>",
    ),
    ("", "<no scheme>://<unparseable>"),
    ("  \t ", "<no scheme>://<unparseable>"),
    (
        "https://peer.example/hook/REMOTECANARY8180",
        "https://peer.example/hook/REMOTECANARY8180",
    ),
    ("word:REMOTECANARY8180", "<no scheme>://<unparseable>"),
];

/// Index of the one row whose rendering keeps a path token by design.
const REMOTE_PATH_TOKEN_ROW_8180: usize = 9;

#[test]
fn remote_url_display_edge_rows_render_exactly_8180() {
    let mut wrong = Vec::new();
    for (row, (input, expected)) in REMOTE_URL_EDGE_ROWS_8180.iter().enumerate() {
        let rendered = remote_url_display(input);
        if row != REMOTE_PATH_TOKEN_ROW_8180 && rendered.contains(REMOTE_EDGE_CANARY_8180) {
            wrong.push(format!("row {row}: the rendering holds the canary"));
        } else if rendered != *expected {
            wrong.push(format!("row {row}: got {rendered:?}, want {expected:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "remote_url_display edge rows:\n{}",
        wrong.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_capabilities_legacy_v1_renders_not_in_response() {
    // Legacy v0.6.3 capabilities responses don't carry the v2 fields.
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "schema_version": "1"
        })))
        .mount(&server)
        .await;
    let env = TestEnv::fresh();
    let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
    let cap = find(&report, "Capabilities");
    // Legacy v1 → no severity bump, but missing fields are rendered.
    assert_eq!(cap.severity, Severity::Info);
    assert_eq!(fact(cap, "schema_version"), "1");
    assert_eq!(fact(cap, "recall_mode_active"), "not_in_response");
    assert_eq!(fact(cap, "reranker_active"), "not_in_response");
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_doctor_preserves_daemon_peer_finding_3582() {
    use crate::federation::peer_posture::{Allowlist, Observation, evaluate};
    use crate::security_profile::SecurityPosture;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    for posture in [SecurityPosture::Standard, SecurityPosture::AsiHard] {
        let daemon_report = evaluate(
            posture,
            Observation::Present,
            Observation::Absent,
            Observation::Absent,
            Observation::Absent,
            Allowlist::Absent,
        );
        let mut caps = crate::config::FeatureTier::Keyword.config().capabilities();
        caps.federation_security = Some(daemon_report);
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&caps))
            .expect(1)
            .mount(&server)
            .await;
        let url = format!("{}/api/v1/capabilities", server.uri());
        let section = tokio::task::spawn_blocking(move || {
            section_capabilities_remote(&url, &RemoteAuth::default())
        })
        .await
        .unwrap();
        assert_eq!(
            section.severity,
            if posture == SecurityPosture::AsiHard {
                Severity::Critical
            } else {
                Severity::Warning
            }
        );
        assert_eq!(fact(&section, "outbound_peers"), "present");
        assert_eq!(fact(&section, "inbound_bindings"), "absent");
        assert_eq!(fact(&section, "inbound_enrollment"), "absent");
        assert!(section.note.as_ref().unwrap().contains("#3582"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_run_via_run_entry_uses_remote_mode_string() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "schema_version": "2",
            "feature_tier": "semantic",
            "features": {
                "recall_mode_active": "hybrid",
                "reranker_active": "none"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/stats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total": 0
        })))
        .mount(&server)
        .await;

    let env_db = TestEnv::fresh().db_path;
    let url = server.uri();
    let (exit, stdout) = tokio::task::spawn_blocking(move || {
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let exit = run(
            &env_db,
            &DoctorArgs {
                remote: Some(url),
                json: true,
                fail_on_warn: false,
                ..DoctorArgs::default()
            },
            &mut out,
        )
        .unwrap();
        (exit, stdout)
    })
    .await
    .unwrap();
    assert_eq!(exit, 0);
    let v: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(v["mode"], "remote");
    // Trailing slash on the URL must be normalized.
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_url_trailing_slash_is_trimmed() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "schema_version": "2",
            "features": {}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/stats"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
        .mount(&server)
        .await;
    let env = TestEnv::fresh();
    // Append a trailing slash; format!("{base}/api/v1/...") would
    // otherwise produce a `//api/v1/` path that wiremock would 404.
    let report = run_remote_in_blocking(format!("{}/", server.uri()), env.db_path.clone()).await;
    let cap = find(&report, "Capabilities");
    assert_eq!(cap.severity, Severity::Info);
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_storage_500_renders_error_without_severity_bump() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/capabilities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "schema_version": "2",
            "features": {}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/stats"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let env = TestEnv::fresh();
    let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
    let storage = find(&report, "Storage");
    // Storage section preserves Info severity even on 5xx — by spec
    // (remote storage is best-effort; sql truth is the local mode).
    assert_eq!(storage.severity, Severity::Info);
    let err = fact(storage, "error");
    assert!(
        err.contains("HTTP 500"),
        "expected HTTP 500 message, got {err}"
    );
}

// ---- v0.6.4-004 — `--tokens` reporter ----
