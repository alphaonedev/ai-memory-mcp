// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8357 — the mTLS client certificate is bound to ONE agent identity
//! (`AI_MEMORY_MTLS_AGENT_BINDING`, `AI_MEMORY_MTLS_AGENT_BINDING_MAP`;
//! 3-agent vote 6def5ab6, decision memory 8cd10d48, Option A).
//!
//! Before #8357 an allowlisted client certificate proved only "some trusted
//! peer"; the agent the request acted as was the self-asserted `X-Agent-Id`.
//! These cells pin: the knob defaults (off with no map, enforce with one),
//! the per-request mismatch refusal / rewrite with a durable forensic row,
//! the boot refusals (plain TLS + map, malformed / duplicate / empty map,
//! reserved id, fingerprint off the allowlist), the `/api/v1/sync/*` rule,
//! the `Binding::ClientCert` provenance and the live mTLS acceptor that
//! resolves the certificate to its agent.

use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::governance::audit as forensic;
use ai_memory::handlers::{ApiKeyState, AppState, Db};
use ai_memory::identity::authority::{Authority, Binding, HttpAuthorityInputs};
use ai_memory::mtls_agent_binding::{
    AGENT_ID_CERTIFICATE_MISMATCH, AGENT_ID_CERTIFICATE_UNMAPPED, AUDIT_KIND_MTLS_AGENT_BINDING,
    AgentBindingMap, AgentBindingMode, AgentBindingTable, CertClaimDecision,
    ClientCertAgentBinding, NO_MAP_WARNING, decide, parse_agent_binding_map, resolve_boot,
};
use ai_memory::tls;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum_server::accept::Accept as _;
use tempfile::{NamedTempFile, TempDir};
use tower::ServiceExt as _;

const MAPPED: &str = "ai:agent-8357-mapped";
const CLAIMED: &str = "ai:agent-8357-claimed";
const FP_A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
const FP_B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

fn forensic_lock() -> &'static Mutex<()> {
    use std::sync::OnceLock;
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn fresh_dir() -> TempDir {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("issue-8357-mtls-agent-binding");
    std::fs::create_dir_all(&root).ok();
    tempfile::tempdir_in(&root).expect("tempdir under .local-runs")
}

fn fp_bytes(hex: &str) -> tls::CertPin {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex");
    }
    tls::CertPin::Sha256(out)
}

fn one_entry_map() -> AgentBindingMap {
    parse_agent_binding_map(&format!("{FP_A} {MAPPED}\n")).expect("valid map")
}

fn collect_kind_rows(dir: &std::path::Path, kind: &str) -> Vec<serde_json::Value> {
    use std::io::{BufRead, BufReader};
    let mut hits = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return hits;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(n) = name.to_str() else { continue };
        if !n.starts_with("forensic-") || !n.to_ascii_lowercase().ends_with(".jsonl") {
            continue;
        }
        let Ok(f) = std::fs::File::open(entry.path()) else {
            continue;
        };
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if v.get("kind").and_then(|k| k.as_str()) == Some(kind) {
                hits.push(v);
            }
        }
    }
    hits
}

/// The opt-out the HTTP-route suites use (precedent
/// `tests/admin_audit_chain_913.rs`): this suite pins agent binding, not
/// #1985 attestation, whose required default is pinned in
/// `tests/agent_attestation_integrity.rs`.
fn permissive_attestation_for_tests() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    // SAFETY: `Once`-gated process-global env write, one stable value for
    // the process lifetime, set before the caller issues any gated store.
    ONCE.call_once(|| unsafe { std::env::set_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0") });
}

fn build_router_fixture(
    api_key: Option<&str>,
    mtls_enforced: bool,
) -> (axum::Router, NamedTempFile) {
    build_router_fixture_with_keys(api_key, mtls_enforced, &[])
}

/// [`build_router_fixture`] with enrolled per-agent keys (`(token, agent)`
/// pairs), wired into both the api-key gate and the authority layer.
fn build_router_fixture_with_keys(
    api_key: Option<&str>,
    mtls_enforced: bool,
    keys: &[(&str, &str)],
) -> (axum::Router, NamedTempFile) {
    let enrolled = || {
        ai_memory::handlers::identity_binding::EnrolledAgentKeys::from_map(
            keys.iter()
                .map(|(token, agent)| {
                    (
                        ai_memory::handlers::identity_binding::api_key_sha256_hex(token),
                        (*agent).to_string(),
                    )
                })
                .collect(),
        )
    };
    permissive_attestation_for_tests();
    let f = NamedTempFile::new().expect("tempfile");
    let db_path = f.path().to_path_buf();
    let _ = ai_memory::db::open(&db_path).expect("db::open");
    let conn = ai_memory::db::open(&db_path).expect("reopen for AppState");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("open SqliteStore"));
    let app_state = AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(enrolled()),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: api_key.map(str::to_string),
        mtls_enforced,
        enrolled_agent_keys: Arc::new(enrolled()),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    (ai_memory::build_router(api_key_state, app_state), f)
}

fn create_request(claimed: Option<&str>, binding: ClientCertAgentBinding) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/api/v1/memories")
        .header("content-type", "application/json");
    if let Some(c) = claimed {
        builder = builder.header("x-agent-id", c);
    }
    builder
        .extension(binding)
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({
                "title": "issue 8357 binding probe",
                "content": "certificate-bound write",
                "namespace": "issue-8357",
                "tier": "mid",
            }))
            .expect("json"),
        ))
        .expect("request")
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body bytes");
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

/// Run one request with the forensic sink pointed at a fresh dir; return the
/// status, the JSON body and the `mtls_agent_binding` rows it wrote.
async fn run_audited(
    router: axum::Router,
    req: Request<Body>,
) -> (StatusCode, serde_json::Value, Vec<serde_json::Value>) {
    let dir = fresh_dir();
    forensic::shutdown();
    forensic::init(dir.path(), None).expect("forensic init");
    let resp = router.oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let body = body_json(resp).await;
    forensic::shutdown();
    let rows = collect_kind_rows(dir.path(), AUDIT_KIND_MTLS_AGENT_BINDING);
    (status, body, rows)
}

// (1) No map: boot unchanged, the knob reads off.
#[test]
fn no_map_boot_is_unchanged_and_knob_reads_off_8357() {
    assert_eq!(
        AgentBindingMode::resolve(None, false).expect("unset"),
        AgentBindingMode::Off
    );
    assert_eq!(
        AgentBindingMode::resolve(None, true).expect("unset with map"),
        AgentBindingMode::Enforce,
        "a configured map defaults the knob to enforce"
    );
    let plain = resolve_boot(None, None, None).expect("no map, plain TLS boots");
    assert_eq!(plain.mode, AgentBindingMode::Off);
    assert!(plain.table.is_none(), "no table, so no per-request binding");
    assert_eq!(
        plain.warnings,
        Vec::<String>::new(),
        "plain TLS with no map raises no boot warning"
    );
    assert!(!plain.audit_no_map);

    let allowlist: HashSet<tls::CertPin> = HashSet::from([fp_bytes(FP_A)]);
    let mtls = resolve_boot(None, None, Some(&allowlist)).expect("mTLS without a map boots");
    assert_eq!(mtls.mode, AgentBindingMode::Off);
    assert!(mtls.table.is_none());
    assert!(mtls.audit_no_map, "mTLS on with no map writes an audit row");
    assert!(
        mtls.warnings.iter().any(|w| w.contains(NO_MAP_WARNING)),
        "mTLS on with no map warns: {:?}",
        mtls.warnings
    );
    for bad in ["", "  ", "enforc", "yes"] {
        assert!(
            AgentBindingMode::resolve(Some(bad), true).is_err(),
            "{bad:?} must refuse, never default"
        );
    }
    assert_eq!(
        AgentBindingMode::resolve(Some(" WARN "), true).expect("warn"),
        AgentBindingMode::Warn
    );
}

// (2) Map + enforce: a claimed id that differs is refused 403 with an audit row.
#[tokio::test]
async fn enforce_mismatch_is_refused_403_with_audit_row_8357() {
    let _g = forensic_lock().lock().await;
    let (router, _db) = build_router_fixture(None, false);
    let req = create_request(
        Some(CLAIMED),
        ClientCertAgentBinding::new(Some(MAPPED.to_string()), AgentBindingMode::Enforce),
    );
    let (status, body, rows) = run_audited(router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["code"], AGENT_ID_CERTIFICATE_MISMATCH, "body: {body}");
    assert!(
        rows.iter()
            .any(|r| r["actor"] == MAPPED && r["decision"] == "deny"),
        "a durable deny row names the certificate's agent: {rows:?}"
    );
}

// (3) Map + warn: served as the mapped id, audit row present, response shows it.
#[tokio::test]
async fn warn_mismatch_is_served_as_mapped_agent_with_audit_row_8357() {
    let _g = forensic_lock().lock().await;
    let (router, _db) = build_router_fixture(None, false);
    let req = create_request(
        Some(CLAIMED),
        ClientCertAgentBinding::new(Some(MAPPED.to_string()), AgentBindingMode::Warn),
    );
    let (status, body, rows) = run_audited(router, req).await;
    assert!(
        status.is_success(),
        "warn serves the request: {status} {body}"
    );
    assert_eq!(
        body["agent_id"], MAPPED,
        "the write is attributed to the certificate's agent: {body}"
    );
    assert!(
        rows.iter()
            .any(|r| r["actor"] == MAPPED && r["decision"] == "rewrite"),
        "a durable rewrite row is written: {rows:?}"
    );
}

// Map + enforce, no claim: the certificate's agent becomes the caller.
#[tokio::test]
async fn enforce_without_claim_adopts_mapped_agent_8357() {
    let _g = forensic_lock().lock().await;
    let (router, _db) = build_router_fixture(None, false);
    let req = create_request(
        None,
        ClientCertAgentBinding::new(Some(MAPPED.to_string()), AgentBindingMode::Enforce),
    );
    let (status, body, rows) = run_audited(router, req).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(body["agent_id"], MAPPED, "{body}");
    assert!(rows.is_empty(), "no mismatch, no audit row: {rows:?}");
}

// (4) Plain TLS (no client auth) + map: boot refused.
#[test]
fn plain_tls_with_map_refuses_boot_8357() {
    let err = resolve_boot(None, Some(one_entry_map()), None)
        .expect_err("a map without client auth must refuse boot");
    assert!(err.to_string().contains("refusing to boot"), "{err:#}");
    // A mapped fingerprint the allowlist cannot admit is an operator error.
    let other: HashSet<tls::CertPin> = HashSet::from([fp_bytes(FP_B)]);
    assert!(resolve_boot(None, Some(one_entry_map()), Some(&other)).is_err());
    let ok: HashSet<tls::CertPin> = HashSet::from([fp_bytes(FP_A)]);
    let outcome = resolve_boot(None, Some(one_entry_map()), Some(&ok)).expect("mTLS + map boots");
    assert_eq!(outcome.mode, AgentBindingMode::Enforce);
    assert_eq!(outcome.table.as_ref().map(|t| t.len()), Some(1));
    let off = resolve_boot(Some("off"), Some(one_entry_map()), Some(&ok)).expect("off boots");
    assert!(off.table.is_none(), "off installs no binding");
    assert!(!off.warnings.is_empty(), "map set but off warns");
}

// (5) Malformed, duplicate or empty map: boot refused.
#[test]
fn malformed_duplicate_or_empty_map_refuses_boot_8357() {
    let cases = [
        String::new(),
        "# only a comment\n\n".to_string(),
        format!("{FP_A}\n"),
        format!("{FP_A} {MAPPED} extra\n"),
        format!("zz{} {MAPPED}\n", &FP_A[2..]),
        format!("{} {MAPPED}\n", &FP_A[..62]),
        format!("{FP_A} {MAPPED}\n{FP_A} {MAPPED}\n"),
        format!("{FP_A} {MAPPED}\n{FP_A} {CLAIMED}\n"),
        format!("{FP_A} bad\nagent\n"),
    ];
    for body in &cases {
        assert!(
            parse_agent_binding_map(body).is_err(),
            "map body {body:?} must refuse boot"
        );
    }
    let two = parse_agent_binding_map(&format!(
        "# rotation: two certs, one agent\n{FP_A} {MAPPED}\nsha256:{FP_B} {MAPPED} # new cert\n"
    ))
    .expect("two fingerprints may name one agent");
    assert_eq!(two.len(), 2);
}

// (6) Sync route with a map: an unmapped peer cert is refused; a mapped
// one becomes the caller id.
#[tokio::test]
async fn sync_route_unmapped_cert_refused_mapped_cert_is_caller_8357() {
    let _g = forensic_lock().lock().await;
    let (router, _db) = build_router_fixture(Some("shared-key-8357"), true);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/sync/since?since=2026-01-01T00:00:00Z")
        .extension(ClientCertAgentBinding::new(None, AgentBindingMode::Enforce))
        .body(Body::empty())
        .expect("request");
    let (status, body, rows) = run_audited(router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["code"], AGENT_ID_CERTIFICATE_UNMAPPED, "body: {body}");
    assert!(
        rows.iter().any(|r| r["decision"] == "deny"),
        "the unmapped refusal is audited: {rows:?}"
    );

    let (router, _db) = build_router_fixture(Some("shared-key-8357"), true);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/sync/since?since=2026-01-01T00:00:00Z")
        .extension(ClientCertAgentBinding::new(
            Some(MAPPED.to_string()),
            AgentBindingMode::Enforce,
        ))
        .body(Body::empty())
        .expect("request");
    let (status, body, _rows) = run_audited(router, req).await;
    assert_ne!(
        status,
        StatusCode::FORBIDDEN,
        "mapped peer is admitted: {body}"
    );
    // The api_key_auth mTLS sync bypass stays: no shared key is presented,
    // yet the refusal (if any) is never the API-key 401. What remains is
    // the separate federation boundary (#1031 / #1789: X-Peer-Id signature
    // and peer enrollment), which this change does not relax.
    assert_ne!(
        body["error"], "missing or invalid API key",
        "the mTLS sync bypass stays: {status} {body}"
    );

    let mapped = ClientCertAgentBinding::new(Some(MAPPED.to_string()), AgentBindingMode::Enforce);
    assert_eq!(
        decide(&mapped, None, true),
        CertClaimDecision::Bound {
            agent: MAPPED.to_string()
        },
        "the mapped agent is the sync caller id"
    );
    assert_eq!(
        mapped.effective_agent_id(),
        Some(MAPPED),
        "sync_since resolves its federation caller from the certificate's agent"
    );
    assert_eq!(
        ClientCertAgentBinding::new(Some(MAPPED.to_string()), AgentBindingMode::Off)
            .effective_agent_id(),
        None,
        "off ignores the map"
    );
    assert_eq!(
        decide(&mapped, Some(CLAIMED), true),
        CertClaimDecision::RefuseMismatch {
            agent: MAPPED.to_string(),
            claimed: CLAIMED.to_string()
        }
    );
    let unmapped = ClientCertAgentBinding::new(None, AgentBindingMode::Enforce);
    assert_eq!(
        decide(&unmapped, Some(CLAIMED), true),
        CertClaimDecision::RefuseUnmapped
    );
    assert_eq!(
        decide(
            &unmapped_binding(AgentBindingMode::Enforce),
            Some(CLAIMED),
            false
        ),
        CertClaimDecision::Pass,
        "an unmapped cert off the sync routes keeps a claimed id the map does not bind"
    );
    let off = ClientCertAgentBinding::new(Some(MAPPED.to_string()), AgentBindingMode::Off);
    assert_eq!(decide(&off, Some(CLAIMED), true), CertClaimDecision::Pass);
}

/// The binding of an allowlisted certificate that is NOT in the map, built
/// the way the live acceptor builds it (`FP_A` -> `MAPPED` is the only entry).
fn unmapped_binding(mode: AgentBindingMode) -> ClientCertAgentBinding {
    AgentBindingTable::new(one_entry_map(), mode).binding_for(Some(&fp_bytes(FP_B)))
}

// Review r1 (code F2 / sec F1): an allowlisted certificate outside the map
// cannot claim an agent id the map binds to another certificate, on any
// route; an unbound claimed id keeps the pre-#8357 posture.
#[tokio::test]
async fn unmapped_cert_cannot_claim_bound_agent_under_enforce() {
    let unmapped = unmapped_binding(AgentBindingMode::Enforce);
    assert_eq!(unmapped.agent_id(), None, "FP_B is not in the map");
    assert_eq!(
        decide(&unmapped, Some(MAPPED), false),
        CertClaimDecision::RefuseBoundClaim {
            claimed: MAPPED.to_string()
        },
        "an unmapped cert claiming a bound agent must not pass under enforce"
    );
    assert_eq!(
        decide(
            &unmapped_binding(AgentBindingMode::Warn),
            Some(MAPPED),
            false
        ),
        CertClaimDecision::WarnBoundClaim {
            claimed: MAPPED.to_string()
        },
        "warn serves the bound claim and audits it"
    );
    assert_eq!(
        decide(&unmapped, Some(MAPPED), true),
        CertClaimDecision::RefuseUnmapped,
        "the sync rule is unchanged"
    );
    assert_eq!(
        decide(&unmapped, Some(CLAIMED), false),
        CertClaimDecision::Pass,
        "an unmapped cert claiming an UNBOUND id keeps the claimed id"
    );
    assert_eq!(decide(&unmapped, None, false), CertClaimDecision::Pass);

    let _g = forensic_lock().lock().await;
    // A write route.
    let (router, _db) = build_router_fixture(None, false);
    let (status, body, rows) =
        run_audited(router, create_request(Some(MAPPED), unmapped.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["code"], AGENT_ID_CERTIFICATE_MISMATCH, "body: {body}");
    assert!(
        rows.iter().any(|r| r["decision"] == "deny"),
        "a durable deny row is written: {rows:?}"
    );
    // A read route: the refusal is not sync- or write-specific.
    let (router, _db) = build_router_fixture(None, false);
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/memories")
        .header("x-agent-id", MAPPED)
        .extension(unmapped.clone())
        .body(Body::empty())
        .expect("request");
    let (status, body, rows) = run_audited(router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["code"], AGENT_ID_CERTIFICATE_MISMATCH, "body: {body}");
    assert!(rows.iter().any(|r| r["decision"] == "deny"), "{rows:?}");
    // An unbound claim is still served as claimed.
    let (router, _db) = build_router_fixture(None, false);
    let (status, body, rows) = run_audited(router, create_request(Some(CLAIMED), unmapped)).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(body["agent_id"], CLAIMED, "{body}");
    assert!(rows.is_empty(), "no binding applies, no row: {rows:?}");
    // Warn serves the bound claim but writes a durable row.
    let (router, _db) = build_router_fixture(None, false);
    let req = create_request(Some(MAPPED), unmapped_binding(AgentBindingMode::Warn));
    let (status, body, rows) = run_audited(router, req).await;
    assert!(status.is_success(), "warn serves: {status} {body}");
    assert!(
        rows.iter().any(|r| r["decision"] == "warn"),
        "warn writes a durable row: {rows:?}"
    );
}

// Review r1 (sec F2): an enrolled per-agent key for ANOTHER agent never
// overrides the certificate binding, header present or absent, whatever the
// #2044 identity mode.
#[tokio::test]
async fn cert_bound_request_with_other_agents_key_is_refused_8357() {
    const GLOBAL: &str = "global-key-8357";
    const OTHER_KEY: &str = "per-agent-key-8357-claimed";
    const OWN_KEY: &str = "per-agent-key-8357-mapped";
    let keys = [(OTHER_KEY, CLAIMED), (OWN_KEY, MAPPED)];
    let bound = |mode| ClientCertAgentBinding::new(Some(MAPPED.to_string()), mode);
    let with_key = |claimed: Option<&str>, key: &str, mode| {
        let mut req = create_request(claimed, bound(mode));
        req.headers_mut()
            .insert("x-api-key", key.parse().expect("header value"));
        req
    };
    let _g = forensic_lock().lock().await;
    for claimed in [None, Some(MAPPED)] {
        let (router, _db) = build_router_fixture_with_keys(Some(GLOBAL), false, &keys);
        let req = with_key(claimed, OTHER_KEY, AgentBindingMode::Enforce);
        let (status, body, rows) = run_audited(router, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "claimed {claimed:?}: {body}");
        assert_eq!(body["code"], AGENT_ID_CERTIFICATE_MISMATCH, "{body}");
        assert!(
            rows.iter()
                .any(|r| r["actor"] == MAPPED && r["decision"] == "deny"),
            "claimed {claimed:?}: a durable deny row: {rows:?}"
        );
    }
    // Warn: the certificate's agent wins, with a durable row.
    let (router, _db) = build_router_fixture_with_keys(Some(GLOBAL), false, &keys);
    let req = with_key(None, OTHER_KEY, AgentBindingMode::Warn);
    let (status, body, rows) = run_audited(router, req).await;
    assert!(status.is_success(), "warn serves: {status} {body}");
    assert_eq!(
        body["agent_id"], MAPPED,
        "the certificate's agent wins: {body}"
    );
    assert!(
        rows.iter()
            .any(|r| r["actor"] == MAPPED && r["decision"] == "rewrite"),
        "{rows:?}"
    );
    // The certificate's own agent's key agrees: served, no row.
    let (router, _db) = build_router_fixture_with_keys(Some(GLOBAL), false, &keys);
    let req = with_key(None, OWN_KEY, AgentBindingMode::Enforce);
    let (status, body, rows) = run_audited(router, req).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(body["agent_id"], MAPPED, "{body}");
    assert!(rows.is_empty(), "{rows:?}");
}

/// Rows in the fixture's `memories` table (the store the router writes).
fn memory_rows(db: &NamedTempFile) -> i64 {
    let conn = ai_memory::db::open(db.path()).expect("db::open");
    conn.query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .expect("count memories")
}

// Review r2 (sec N1, #8555): an allowlisted certificate outside the map
// cannot act as a BOUND agent by presenting that agent's enrolled per-agent
// api key with no `X-Agent-Id`; the per-agent-key channel obeys the same
// bound-agent rule as the header channel.
#[tokio::test]
async fn unmapped_cert_with_bound_agents_key_refused_under_enforce_8555() {
    const GLOBAL: &str = "global-key-8555";
    const BOUND_KEY: &str = "per-agent-key-8555-mapped";
    const UNMAPPED_ACTOR: &str = "anonymous:cert-unmapped";
    let keys = [(BOUND_KEY, MAPPED)];
    let with_key = |claimed: Option<&str>, mode| {
        let mut req = create_request(claimed, unmapped_binding(mode));
        req.headers_mut()
            .insert("x-api-key", BOUND_KEY.parse().expect("header value"));
        req
    };
    let _g = forensic_lock().lock().await;
    // Enforce, no header: refused, deny row as the unmapped actor, no write.
    let (router, db) = build_router_fixture_with_keys(Some(GLOBAL), false, &keys);
    let (status, body, rows) = run_audited(router, with_key(None, AgentBindingMode::Enforce)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["code"], AGENT_ID_CERTIFICATE_MISMATCH, "{body}");
    assert!(
        rows.iter()
            .any(|r| r["actor"] == UNMAPPED_ACTOR && r["decision"] == "deny"),
        "a durable deny row: {rows:?}"
    );
    assert_eq!(memory_rows(&db), 0, "the refused write must not land");
    // Warn, no header: served as the key's agent, with a durable warn row.
    let (router, db) = build_router_fixture_with_keys(Some(GLOBAL), false, &keys);
    let (status, body, rows) = run_audited(router, with_key(None, AgentBindingMode::Warn)).await;
    assert_eq!(status, StatusCode::CREATED, "warn serves: {body}");
    assert_eq!(
        body["agent_id"], MAPPED,
        "served as the key's agent: {body}"
    );
    assert!(
        rows.iter()
            .any(|r| r["actor"] == UNMAPPED_ACTOR && r["decision"] == "warn"),
        "a durable warn row: {rows:?}"
    );
    assert_eq!(memory_rows(&db), 1, "warn serves the write");
    // Enforce, header = the bound agent: the header channel's 403 is unchanged.
    let (router, db) = build_router_fixture_with_keys(Some(GLOBAL), false, &keys);
    let (status, body, rows) =
        run_audited(router, with_key(Some(MAPPED), AgentBindingMode::Enforce)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(body["code"], AGENT_ID_CERTIFICATE_MISMATCH, "{body}");
    assert!(
        rows.iter()
            .any(|r| r["actor"] == UNMAPPED_ACTOR && r["decision"] == "deny"),
        "{rows:?}"
    );
    assert_eq!(memory_rows(&db), 0);
}

// Review r1 (sec F4) + #10719 boot-brick guard: on an mTLS listener
// (`--mtls-allowlist` configured), `warn` / `enforce` with no map refuses
// boot; on a non-mTLS listener (`allowlist = None`), `warn` / `enforce` with
// no map is INERT (warns rather than bricking standalone `asi-hard` daemons).
// Unset or `off` with no map boots in both cases.
#[test]
fn explicit_mode_without_map_refuses_boot_8357() {
    let allowlist: HashSet<tls::CertPin> = HashSet::from([fp_bytes(FP_A)]);
    for mode in ["enforce", "warn", " Enforce "] {
        let err = resolve_boot(Some(mode), None, Some(&allowlist))
            .expect_err("an mTLS listener with enforce/warn and no map must refuse boot");
        assert!(err.to_string().contains("refusing to boot"), "{err:#}");

        let inert = resolve_boot(Some(mode), None, None)
            .expect("a non-mTLS listener with enforce/warn and no map must remain inert");
        assert!(inert.table.is_none());
        assert!(!inert.audit_no_map);
        assert!(
            inert.warnings.iter().any(|w| w.contains("INERT")),
            "expected INERT warning for non-mTLS {mode:?}: {:?}",
            inert.warnings
        );
    }
    assert!(resolve_boot(Some("off"), None, Some(&allowlist)).is_ok());
    assert!(resolve_boot(None, None, Some(&allowlist)).is_ok());
    assert!(resolve_boot(None, None, None).is_ok());
}

// (7) A reserved id in the map is refused.
#[test]
fn reserved_agent_id_in_map_refused_8357() {
    for reserved in ai_memory::validate::RESERVED_AGENT_IDS {
        assert!(
            parse_agent_binding_map(&format!("{FP_A} {reserved}\n")).is_err(),
            "reserved id {reserved:?} must be refused"
        );
    }
}

// `Binding::ClientCert` provenance through the authority resolver.
#[test]
fn authority_binding_client_cert_8357() {
    assert_eq!(Binding::ClientCert.as_str(), "client_cert");
    assert!(Binding::ClientCert.is_key_bound());
    let inputs = || HttpAuthorityInputs {
        header_agent_id: Some(MAPPED),
        key_bound_principal: None,
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        enrolled_keys_present: false,
        admin_allowlist: &[],
        header_trusted: false,
    };
    let bound = Authority::resolve_http_with_cert(inputs(), Some(MAPPED)).expect("resolve");
    assert_eq!(bound.binding(), Binding::ClientCert);
    assert_eq!(bound.principal(), MAPPED);
    let other = Authority::resolve_http_with_cert(inputs(), Some(CLAIMED)).expect("resolve");
    assert_eq!(
        other.binding(),
        Binding::Claimed,
        "a cert for another agent binds nothing"
    );
    let plain = Authority::resolve_http(inputs()).expect("resolve");
    assert_eq!(plain.binding(), Binding::Claimed);
}

// ---------------------------------------------------------------------------
// Live mTLS acceptor: the presenting certificate resolves to its agent.
// ---------------------------------------------------------------------------

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/tls")
        .join(rel)
}

fn fixture_fingerprint() -> String {
    std::fs::read_to_string(fixture("valid_cert_sha256.txt"))
        .expect("fixture fingerprint")
        .trim()
        .to_string()
}

async fn mtls_config() -> axum_server::tls_rustls::RustlsConfig {
    ai_memory::tls::install_default_tls_crypto_provider();
    let allowlist = NamedTempFile::new().expect("tempfile");
    std::fs::write(allowlist.path(), fixture_fingerprint()).expect("write allowlist");
    tls::load_mtls_rustls_config(
        &fixture("valid_cert.pem"),
        &fixture("valid_key_pkcs8.pem"),
        allowlist.path(),
    )
    .await
    .expect("mTLS server config")
}

/// The server name the client sends; it matches the fixture leaf's only
/// SAN (`DNS:ai-memory-test.local`), so the pinned lookup needs no override.
const SERVER_NAME: &str = "ai-memory-test.local";

/// Client config that verifies the test server by pinning the SHA-256 of
/// the leaf the server loads (`valid_cert.pem`, via the production
/// [`tls::build_rustls_pinning_client_config`]; unpinned hosts refused) and
/// presents the allowlisted client certificate. No accept-any verifier
/// (#8179 guard).
async fn allowlisted_client_config() -> rustls::ClientConfig {
    use sha2::{Digest as _, Sha256};
    let leaf_pem = tokio::fs::read(fixture("valid_cert.pem"))
        .await
        .expect("server leaf");
    let chain = tls::rustls_pki_pem_iter_certs(&leaf_pem).expect("parse server leaf");
    let leaf = chain.first().expect("fixture carries a leaf");
    let pin: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
    let pins = tls::PinnedFingerprints::try_from_map(HashMap::from([(
        SERVER_NAME.to_string(),
        HashSet::from([pin]),
    )]))
    .expect("one host, one pin");
    tls::build_rustls_pinning_client_config(
        pins,
        Some(&fixture("valid_cert.pem")),
        Some(&fixture("valid_key_pkcs8.pem")),
    )
    .expect("pinned client config")
}

fn spawn_client(addr: std::net::SocketAddr, config: rustls::ClientConfig) {
    std::thread::spawn(move || {
        let server_name =
            rustls::pki_types::ServerName::try_from(SERVER_NAME.to_string()).expect("server name");
        let mut conn =
            rustls::ClientConnection::new(Arc::new(config), server_name).expect("client conn");
        let Ok(mut sock) = std::net::TcpStream::connect(addr) else {
            return;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        let _ = stream.write_all(b"ping");
        let _ = stream.flush();
        let mut buf = [0u8; 16];
        let _ = stream.read(&mut buf);
    });
}

#[tokio::test]
async fn acceptor_resolves_presenting_cert_to_mapped_agent_8357() {
    let config = mtls_config().await;
    let map = parse_agent_binding_map(&format!("{} {MAPPED}\n", fixture_fingerprint()))
        .expect("map over the fixture fingerprint");
    let table = Arc::new(AgentBindingTable::new(map, AgentBindingMode::Enforce));
    let acceptor = tls::serve_rustls_acceptor_with_bindings(&config, None, Some(table));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    spawn_client(addr, allowlisted_client_config().await);
    let (tcp, _peer) = listener.accept().await.expect("tcp accept");
    let accepted = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp, ()))
        .await
        .expect("handshake within budget")
        .expect("allowlisted cert completes the handshake");
    let binding = accepted
        .1
        .client_cert_agent_binding()
        .expect("a binding extension is installed when a table is active");
    assert_eq!(binding.agent_id(), Some(MAPPED));
    assert_eq!(binding.mode(), AgentBindingMode::Enforce);
}

// Boot-brick guard when `asi-hard` pins `AI_MEMORY_MTLS_AGENT_BINDING=enforce`:
// - Without `--mtls-allowlist` (`allowlist = None`), `enforce` (or `warn`) with
//   no map MUST NOT brick boot (it is inert, mirroring `FED_CERT_PEER_BINDING`).
// - With `--mtls-allowlist` (`allowlist = Some`), `enforce` without a binding
//   map MUST FAIL CLOSED at boot, and succeeds with a valid binding map.
#[test]
fn asi_hard_non_mtls_boot_does_not_brick_while_mtls_without_map_fails_closed() {
    let allowlist: HashSet<tls::CertPin> = HashSet::from([fp_bytes(FP_A)]);

    // 1. Non-mTLS (`allowlist = None`) + enforce/warn + no map -> boots (inert), never bricks.
    for mode in ["enforce", "warn", " Enforce "] {
        let outcome = resolve_boot(Some(mode), None, None)
            .unwrap_or_else(|e| panic!("non-mTLS {mode:?} without map must NOT brick boot: {e:#}"));
        assert!(outcome.table.is_none(), "no map -> no active table");
        assert!(
            !outcome.audit_no_map,
            "non-mTLS listener must not emit mTLS no-map audit row"
        );
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("INERT") && w.contains("--mtls-allowlist")),
            "non-mTLS inert posture must emit clear warning: {:?}",
            outcome.warnings
        );
    }

    // 2. mTLS (`allowlist = Some`) + enforce/warn + no map -> FAILS CLOSED.
    for mode in ["enforce", "warn", " Enforce "] {
        let err = resolve_boot(Some(mode), None, Some(&allowlist))
            .expect_err("mTLS listener with enforce/warn and no binding map must fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("refusing to boot")
                && msg.contains("AI_MEMORY_MTLS_AGENT_BINDING")
                && msg.contains("AI_MEMORY_MTLS_AGENT_BINDING_MAP"),
            "refusal must name both knobs and refusing to boot: {msg}"
        );
    }

    // 3. mTLS (`allowlist = Some`) + enforce + valid map -> SUCCEEDS with active table.
    let ok = resolve_boot(Some("enforce"), Some(one_entry_map()), Some(&allowlist))
        .expect("mTLS + enforce + valid map must boot");
    assert_eq!(ok.mode, AgentBindingMode::Enforce);
    assert!(ok.table.is_some());
    assert!(ok.warnings.is_empty(), "{:?}", ok.warnings);
    assert!(!ok.audit_no_map);
}

// QUAL-B4: `cnsa2` + `sha384:<96-hex>` `--mtls-allowlist` + `asi-hard`
// (`AI_MEMORY_MTLS_AGENT_BINDING=enforce`) boots cleanly end-to-end (both
// `resolve_boot` / `serve_check_report` / `boot_from_env` AND live CNSA 2.0
// mTLS handshake resolving both `ClientCertAgentBinding` and `ClientCertPeerId`),
// while still failing closed on SHA-256-only allowlists, missing map under
// enforce, or mismatched SHA-256 map against a SHA-384-only allowlist.
#[tokio::test]
async fn cnsa2_sha384_allowlist_agent_and_peer_binding_handshake_qual_b4() {
    tls::install_default_tls_crypto_provider();
    let dir = fresh_dir();
    let leaf_pem = tokio::fs::read(fixture("valid_cert.pem"))
        .await
        .expect("server leaf");
    let chain = tls::rustls_pki_pem_iter_certs(&leaf_pem).expect("parse leaf");
    let leaf = chain.first().expect("leaf cert");
    let pin384 = tls::CertPin::sha384_of_der(leaf.as_ref());
    let pin256 = tls::CertPin::sha256_of_der(leaf.as_ref());
    let pin384_str = pin384.hex_canonical();
    let pin256_str = pin256.hex_canonical();

    // 1. `sha384:` allowlist + `sha384:` agent map + `sha384:` peer map load under `cnsa2`.
    let allowlist_path = dir.path().join("cnsa2-allowlist.txt");
    std::fs::write(&allowlist_path, format!("{pin384_str}\n")).expect("write allowlist");
    let config = tls::load_mtls_rustls_config_with_profile(
        &fixture("valid_cert.pem"),
        &fixture("valid_key_pkcs8.pem"),
        &allowlist_path,
        tls::TlsProfile::Cnsa2,
    )
    .await
    .expect("cnsa2 mTLS config with sha384 allowlist must load");

    let agent_map = parse_agent_binding_map(&format!("{pin384_str} {MAPPED}\n"))
        .expect("sha384 agent binding map parses");
    let loaded_allowlist = tls::load_cert_pin_allowlist(&allowlist_path)
        .await
        .expect("load cert pin allowlist");
    let boot = resolve_boot(Some("enforce"), Some(agent_map), Some(&loaded_allowlist))
        .expect("cnsa2 sha384 allowlist + enforce + sha384 agent map must boot");
    let table = boot.table.expect("active agent binding table");

    let peer_map_path = dir.path().join("cnsa2-peer-binding.map");
    std::fs::write(&peer_map_path, format!("{pin384_str} peer-cnsa2\n"))
        .expect("write peer binding map");
    let peer_bindings =
        tls::load_cert_peer_binding_map(&peer_map_path).expect("sha384 peer binding map parses");

    // 2. Live CNSA 2.0 mTLS handshake resolves BOTH `ClientCertAgentBinding` and `ClientCertPeerId`.
    let pins = tls::PinnedFingerprints::try_from_pin_map(HashMap::from([(
        SERVER_NAME.to_string(),
        HashSet::from([pin384]),
    )]))
    .expect("cnsa2 server pin");
    let client_cfg = tls::build_rustls_pinning_client_config_with_profile(
        pins,
        Some(&fixture("valid_cert.pem")),
        Some(&fixture("valid_key_pkcs8.pem")),
        tls::TlsProfile::Cnsa2,
    )
    .expect("cnsa2 pinned client config");

    let acceptor =
        tls::serve_rustls_acceptor_with_bindings(&config, Some(peer_bindings), Some(table));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    spawn_client(addr, client_cfg);
    let (tcp, _peer) = listener.accept().await.expect("tcp accept");
    let accepted = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp, ()))
        .await
        .expect("handshake within budget")
        .expect("cnsa2 sha384 mTLS handshake completes");
    let agent_binding = accepted
        .1
        .client_cert_agent_binding()
        .expect("agent binding extension installed");
    assert_eq!(agent_binding.agent_id(), Some(MAPPED));
    assert_eq!(agent_binding.mode(), AgentBindingMode::Enforce);
    assert_eq!(
        accepted.1.client_cert_peer_id().0.as_deref(),
        Some("peer-cnsa2")
    );

    // 3. Mismatched SHA-256 map against SHA-384-only allowlist fails closed with actionable hint.
    let sha256_map = parse_agent_binding_map(&format!("{pin256_str} {MAPPED}\n"))
        .expect("sha256 agent map parses");
    let mismatch_err = resolve_boot(
        Some("enforce"),
        Some(sha256_map.clone()),
        Some(&loaded_allowlist),
    )
    .expect_err("sha256 map against sha384-only allowlist must fail closed");
    assert!(
        format!("{mismatch_err:#}").contains("sha384:<96-hex>"),
        "expected sha384 hint, got: {mismatch_err:#}"
    );

    // 4. Dual-pin allowlist (sha384 + sha256) with sha256 map boots cleanly and resolves DER.
    let dual_allowlist = HashSet::from([pin384, pin256]);
    let dual_boot = resolve_boot(Some("enforce"), Some(sha256_map), Some(&dual_allowlist))
        .expect("dual-pin allowlist + sha256 map boots");
    let dual_table = dual_boot.table.expect("dual table");
    assert_eq!(
        dual_table.binding_for_der(Some(leaf.as_ref())).agent_id(),
        Some(MAPPED)
    );
}

#[tokio::test]
async fn cnsa2_serve_check_and_boot_from_paths_accept_sha384_and_refuse_downgrade_qual_b4() {
    let dir = fresh_dir();
    let pin384 = format!("sha384:{}", "aa".repeat(48));
    let pin256 = "bb".repeat(32);

    let sha384_allow = dir.path().join("allow-sha384.txt");
    std::fs::write(&sha384_allow, format!("{pin384}\n")).expect("write sha384 allowlist");
    let sha256_allow = dir.path().join("allow-sha256.txt");
    std::fs::write(&sha256_allow, format!("{pin256}\n")).expect("write sha256 allowlist");
    let empty_allow = dir.path().join("allow-empty.txt");
    std::fs::write(&empty_allow, "# empty\n").expect("write empty allowlist");
    let sha384_map = dir.path().join("map-sha384.txt");
    std::fs::write(&sha384_map, format!("{pin384} {MAPPED}\n")).expect("write sha384 map");
    let sha256_map = dir.path().join("map-sha256.txt");
    std::fs::write(&sha256_map, format!("{pin256} {MAPPED}\n")).expect("write sha256 map");

    // 1. `cnsa2` + `sha384:` allowlist + `enforce` + `sha384:` map -> PASSES `serve_check_report_with` & `resolve_boot_from_paths`!
    let report = ai_memory::mtls_agent_binding::serve_check_report_with(
        Some("enforce"),
        Some(&sha384_map),
        Some(&sha384_allow),
        tls::TlsProfile::Cnsa2,
    )
    .await
    .expect("cnsa2 sha384 allowlist + enforce + map must pass serve --check");
    assert_eq!(report["mtls_agent_binding"]["mode"], "enforce");
    assert_eq!(report["mtls_agent_binding"]["active"], true);
    assert_eq!(
        report["mtls_agent_binding"]["entries"][0]["fingerprint"],
        pin384
    );
    assert_eq!(
        report["mtls_agent_binding"]["entries"][0]["agent_id"],
        MAPPED
    );

    // 2. `cnsa2` + SHA-256-only allowlist -> FAILS CLOSED.
    let downgrade_err = ai_memory::mtls_agent_binding::serve_check_report_with(
        Some("enforce"),
        Some(&sha256_map),
        Some(&sha256_allow),
        tls::TlsProfile::Cnsa2,
    )
    .await
    .expect_err("cnsa2 must reject sha256-only allowlist in serve --check");
    assert!(
        format!("{downgrade_err:#}").contains("requires SHA-384"),
        "expected SHA-384 refusal, got: {downgrade_err:#}"
    );

    // 3. Empty allowlist -> FAILS CLOSED.
    assert!(
        ai_memory::mtls_agent_binding::resolve_boot_from_paths(
            Some("off"),
            None,
            Some(&empty_allow),
            tls::TlsProfile::Cnsa2,
        )
        .await
        .is_err()
    );

    // 4. `cnsa2` + `sha384:` allowlist + `enforce` + NO map -> FAILS CLOSED with missing-map refusal (not parse error).
    let no_map_err = ai_memory::mtls_agent_binding::resolve_boot_from_paths(
        Some("enforce"),
        None,
        Some(&sha384_allow),
        tls::TlsProfile::Cnsa2,
    )
    .await
    .expect_err("enforce with sha384 allowlist and no map must fail closed");
    assert!(
        format!("{no_map_err:#}").contains("AI_MEMORY_MTLS_AGENT_BINDING_MAP"),
        "expected missing-map refusal, got: {no_map_err:#}"
    );

    // 5. `cnsa2` + `sha384:` allowlist + `off` + NO map -> boots cleanly (with warning).
    let off = ai_memory::mtls_agent_binding::resolve_boot_from_paths(
        Some("off"),
        None,
        Some(&sha384_allow),
        tls::TlsProfile::Cnsa2,
    )
    .await
    .expect("cnsa2 sha384 allowlist + off boots");
    assert!(off.table.is_none());

    // 6. `cnsa2` + mixed allowlist `{sha384:valid, sha256:other}` paired with a map
    //    binding `sha256:other` FAILS CLOSED (cnsa2 strips ignored sha256 allowlist pins
    //    before cross-checking the agent map, returning the sha384 hint!).
    let mixed_allow = dir.path().join("allow-mixed.txt");
    std::fs::write(&mixed_allow, format!("{pin384}\n{pin256}\n")).expect("write mixed allowlist");
    let mixed_cnsa2_err = ai_memory::mtls_agent_binding::resolve_boot_from_paths(
        Some("enforce"),
        Some(&sha256_map),
        Some(&mixed_allow),
        tls::TlsProfile::Cnsa2,
    )
    .await
    .expect_err("cnsa2 must reject sha256 map entry even when allowlist also contains sha256 pin");
    assert!(
        format!("{mixed_cnsa2_err:#}").contains("sha384:<96-hex>"),
        "expected sha384 hint on mixed allowlist under cnsa2, got: {mixed_cnsa2_err:#}"
    );
    // Same mixed allowlist with sha384 map under cnsa2 SUCCEEDS.
    let mixed_cnsa2_ok = ai_memory::mtls_agent_binding::resolve_boot_from_paths(
        Some("enforce"),
        Some(&sha384_map),
        Some(&mixed_allow),
        tls::TlsProfile::Cnsa2,
    )
    .await
    .expect("cnsa2 accepts sha384 map against mixed allowlist");
    assert!(mixed_cnsa2_ok.table.is_some());

    // 7. Legacy `interop` + `sha256` allowlist + `sha256` map -> 100% backward compatible!
    let legacy = ai_memory::mtls_agent_binding::serve_check_report_with(
        Some("enforce"),
        Some(&sha256_map),
        Some(&sha256_allow),
        tls::TlsProfile::Interop,
    )
    .await
    .expect("interop sha256 allowlist + map remains backward compatible");
    assert_eq!(legacy["mtls_agent_binding"]["active"], true);
    assert_eq!(
        legacy["mtls_agent_binding"]["entries"][0]["fingerprint"],
        pin256
    );
}
