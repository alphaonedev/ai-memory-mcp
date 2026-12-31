// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Transit-encryption, unstamped-owners, corrupt-governance, and key-posture
//! diagnostic probes. Forensic-log, logging-pipeline, and audit-trail probes
//! live in `audit_sections` and are re-exported here.

mod audit_sections;

pub(super) use audit_sections::{
    AuditTrailProbe, ForensicLogProbe, LoggingPipelineProbe, audit_configured_enabled_3975,
    forensic_dir_for_doctor, section_forensic_log_4199,
};

use super::probe::{
    DiagnosticProbe, REFUSE_STORE_URL_SSLMODE, ReportSection, SECTION_CORRUPT_GOVERNANCE,
    SECTION_KEY_POSTURE, SECTION_TRANSIT_ENCRYPTION, SECTION_UNSTAMPED_OWNERS, Severity,
    append_note, severity_max, unresolved_fact,
};
use anyhow::Result;

/// The `mcp_federation_forward_url` posture line: the fact text and whether
/// the next boot REFUSES on it. #3863 — decided by the SAME parse-then-
/// allowlist classifier the boot gate uses, so a spelling the gate refuses
/// (`http:/peer`, `http:peer`, `http:\\peer`, a non-http scheme, an empty
/// value) can never be attested here as `https`. Origin only — a forward
/// URL can carry a token; never echo it.
pub(super) fn forward_url_posture(url: Option<&str>) -> (String, bool) {
    use crate::transit_encryption::{self, OutboundUrlClass};
    match url {
        None => ("unset".to_string(), false),
        Some(u) => match transit_encryption::classify_outbound_url(u) {
            OutboundUrlClass::Https => (
                format!("https ({})", transit_encryption::url_origin_for_refusal(u)),
                false,
            ),
            OutboundUrlClass::PlaintextHttp => ("PLAINTEXT http — REFUSES boot".to_string(), true),
            OutboundUrlClass::OtherScheme(scheme) => (
                format!("unsupported scheme {scheme:?} — REFUSES boot"),
                true,
            ),
            OutboundUrlClass::Unparseable => {
                ("not a valid absolute URL — REFUSES boot".to_string(), true)
            }
        },
    }
}

/// #9367 V-5 — whether the MCP forwarder's per-agent key variable
/// (`AI_MEMORY_AGENT_API_KEY_FILE`) is set, reported only when a forward URL is
/// configured: `set` or `unset`, never the path and never the file content.
/// An empty value is `unset`, as the forwarder and `bind-api-key` read it.
pub(super) fn forward_agent_key_file_fact(
    forward_url: Option<&str>,
    env_value: Option<&std::ffi::OsStr>,
) -> Option<String> {
    forward_url?;
    let set = env_value.is_some_and(|v| !v.is_empty());
    Some(if set { "set" } else { "unset" }.to_string())
}

/// v1.0.0 #3705 — every transit surface versus the mandate.
///
/// Read-only. The daemon's own listener is argv-only (`--tls-cert` /
/// `--tls-key`) and therefore unobservable from doctor; what IS observable
/// is everything that decides a boot before a socket exists: the
/// `AI_MEMORY_REQUIRE_TLS` token (one grammar; falsy or unrecognised
/// refuses), the removed downgrade paths (a truthy value refuses), the MCP
/// forward URL scheme, the PostgreSQL DSN `sslmode` floor, and — once the
/// store is open — the webhook subscriptions whose target is plaintext
/// (refused at dispatch and at create). LLM / embedding egress URLs are
/// DETECTED only: they carry prompt and memory content, but their
/// refusal is the open item the operator has not ruled on yet.
#[allow(deprecated)] // the legacy flat `ollama_url` is still a live egress URL
pub(super) fn section_transit_encryption_3705(
    conn: Option<&rusqlite::Connection>,
) -> ReportSection {
    use crate::transit_encryption::{
        self, ENV_REQUIRE_TLS, ISSUE_TAG, MANDATE, PG_SSLMODE_FLOOR, RequireTls,
    };
    let app_config = if crate::config::skip_config() {
        crate::config::AppConfig::default()
    } else {
        crate::config::AppConfig::load_for_boot().unwrap_or_default()
    };
    // Everything that will REFUSE the next boot / connect, by name.
    let mut refuses: Vec<String> = Vec::new();
    let token = match transit_encryption::require_tls_token() {
        RequireTls::Floor => "unset (floor)".to_string(),
        RequireTls::Affirmed => "affirmed".to_string(),
        RequireTls::DowngradeRequested(t) => {
            refuses.push(format!("{ENV_REQUIRE_TLS}={t:?}"));
            format!("downgrade requested: {t:?} — REFUSES boot")
        }
        RequireTls::Unrecognised(t) => {
            refuses.push(format!("{ENV_REQUIRE_TLS}={t:?}"));
            format!("unrecognised: {t:?} — REFUSES boot")
        }
    };
    let armed = transit_encryption::armed_downgrade_paths();
    let downgrade_paths = if armed.is_empty() {
        "none".to_string()
    } else {
        refuses.extend(armed.iter().map(|s| (*s).to_string()));
        format!("{} — REFUSES boot", armed.join(", "))
    };
    let (forward_url, forward_refuses) =
        forward_url_posture(app_config.mcp_federation_forward_url.as_deref());
    if forward_refuses {
        refuses.push(crate::config::shape::detector::SIGNAL_MCP_FEDERATION_FORWARD.to_string());
    }
    let store_url_sslmode = match crate::store_url::resolve_store_url(None) {
        Ok(None) => "sqlite (no store URL)".to_string(),
        Ok(Some(dsn))
            if !dsn
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("postgres") =>
        {
            "sqlite (store URL is not postgres)".to_string()
        }
        // #3866 — the transport is rendered, never inferred from the query
        // string: a Unix-socket DSN is refused at connect whatever it says.
        Ok(Some(dsn)) => match transit_encryption::dsn_floor_verdict(&dsn) {
            transit_encryption::SslmodeFloor::Pinned { host } => {
                format!("postgres over TCP ({host}): sslmode={PG_SSLMODE_FLOOR} pinned")
            }
            transit_encryption::SslmodeFloor::NotPinned { host } => {
                refuses.push(REFUSE_STORE_URL_SSLMODE.to_string());
                format!(
                    "postgres over TCP ({host}): sslmode={PG_SSLMODE_FLOOR} NOT pinned — REFUSES at connect"
                )
            }
            transit_encryption::SslmodeFloor::UnixSocket { dir } => {
                refuses.push("store URL transport".to_string());
                format!(
                    "postgres over a Unix-domain socket (host={dir}): sslmode does not apply on this transport — REFUSES at connect (#3866)"
                )
            }
            transit_encryption::SslmodeFloor::Unparseable => {
                refuses.push("store URL".to_string());
                "postgres: DSN not parseable by the driver — REFUSES at connect (#3866)".to_string()
            }
            // #4434 — the driver dials a different host than the text names.
            transit_encryption::SslmodeFloor::DriverHost { named, dialed } => {
                refuses.push("store URL host".to_string());
                format!(
                    "postgres over TCP: the URL names host {named} but the driver will dial {dialed} — REFUSES at connect (#4434)"
                )
            }
            // #4434 — a build without sal-postgres cannot resolve the
            // driver's sslmode and refuses a postgres store at boot (#2679).
            // Critical (it WILL refuse), never a claim of "pinned".
            transit_encryption::SslmodeFloor::Unverifiable { host } => {
                refuses.push(REFUSE_STORE_URL_SSLMODE.to_string());
                format!(
                    "postgres over TCP ({host}): sslmode UNVERIFIABLE in this build (no sal-postgres driver; the daemon refuses a postgres store, #2679) — REFUSES at boot (#4434)"
                )
            }
            // #4434 — the driver resolves a weaker sslmode than the text
            // shows; this is the SAME verdict the connect funnel enforces.
            transit_encryption::SslmodeFloor::DriverResolved { host, resolved } => {
                refuses.push(REFUSE_STORE_URL_SSLMODE.to_string());
                format!(
                    "postgres over TCP ({host}): the driver resolves sslmode={resolved}, not {PG_SSLMODE_FLOOR} — REFUSES at connect (#4434)"
                )
            }
        },
        Err(e) => format!("unresolvable: {e:#}"),
    };
    let (webhook_targets, webhook_plaintext) = match conn {
        None => (
            crate::config::shape::detector::SignalState::Unobservable
                .as_str()
                .to_string(),
            0_i64,
        ),
        Some(c) => match crate::storage::cli_queries::count_plaintext_http_subscriptions(c) {
            Ok(n) => (format!("{n} (refused at dispatch and at create)"), n),
            Err(e) => (format!("unreadable: {e}"), 0_i64),
        },
    };
    // DETECT ONLY — the operator's ruling on model-server egress is open.
    let mut egress: Vec<&str> = Vec::new();
    if app_config
        .llm
        .as_ref()
        .and_then(|l| l.base_url.as_deref())
        .is_some_and(transit_encryption::url_is_plaintext_http)
    {
        egress.push("[llm].base_url");
    }
    if app_config
        .embeddings
        .as_ref()
        .and_then(|e| e.url.as_deref().or(e.base_url.as_deref()))
        .is_some_and(transit_encryption::url_is_plaintext_http)
    {
        egress.push(crate::config::config_keys::EMBEDDINGS_URL);
    }
    if app_config.ollama_url.is_some()
        && transit_encryption::url_is_plaintext_http(app_config.effective_ollama_url())
    {
        egress.push("ollama_url (legacy)");
    }
    let llm_egress = if egress.is_empty() {
        "none configured (the compiled Ollama default is plaintext http://localhost:11434 \
         when a local model server is used — detected, not enforced)"
            .to_string()
    } else {
        format!(
            "{} — PLAINTEXT model-server egress carries prompt and memory content \
             (detected only; refusal awaits the operator's ruling)",
            egress.join(", ")
        )
    };
    // v1.0.0 #3709 item 1 — the zero-config local certificate under
    // `<key_dir>/tls/`: absent (first boot generates it), present with its
    // expiry and SANs, inside the renewal window (renews at next boot or by
    // the daily in-daemon task), expired (refuses), or unreadable (a corrupt
    // artefact is reported, never treated as absent).
    // 3x7 audit ruling (#3709): zero-config local-CA minting is for the
    // SINGLETON shape only — an unmanaged CA on a fleet-shaped estate is an
    // audit finding, so a fleet must bring enterprise PKI. The shape is the
    // operator's DECLARATION (`[deployment] shape`, absent = singleton) —
    // never the observed signals: the #3700 detector may warn about an
    // undeclared promotion, it may not re-posture (promotion is an operator
    // act), and this section follows the same rule.
    let declared = app_config.effective_shape();
    let key_dir = crate::identity::keypair::resolved_default_key_dir_path();
    // #3709 review F2 (rule (s)) — the leaf line RENDERS the ONE listener
    // verdict (`tls_bootstrap::listener_verdict`, the predicate `serve`
    // refuses or serves by and `tls status` renders); doctor adds nothing
    // of its own to the decision, only the facts around it.
    let mut leaf_warning = false;
    let local_tls_material = match key_dir
        .as_ref()
        .map_err(|e| format!("{e:#}"))
        .and_then(|dir| crate::tls_bootstrap::leaf_status(dir).map_err(|e| format!("{e:#}")))
    {
        Ok(status) => {
            use crate::tls_bootstrap::ListenerVerdict;
            let verdict = crate::tls_bootstrap::listener_verdict(&status, declared);
            match &verdict {
                ListenerVerdict::RefusesOperatorExpired { .. } => {
                    refuses.push("operator-supplied TLS certificate expired".to_string());
                }
                ListenerVerdict::RefusesFleetNeedsPki { .. } => {
                    refuses.push("declared non-singleton shape without enterprise PKI".to_string());
                }
                ListenerVerdict::RefusesCertWithoutKey => {
                    refuses.push(
                        "installed TLS certificate has no matching private key (#3709)".to_string(),
                    );
                }
                ListenerVerdict::RefusesKeyWithoutCert => {
                    refuses.push(
                        "installed TLS private key has no matching certificate (#3709)".to_string(),
                    );
                }
                ListenerVerdict::RenewsLocal { .. } => leaf_warning = true,
                ListenerVerdict::MintsLocal
                | ListenerVerdict::ServesLocal { .. }
                | ListenerVerdict::ServesOperator { .. } => {}
            }
            if status.present {
                format!(
                    "present ({}, issuer {:?}, SANs: {}) — {}",
                    verdict.source(),
                    status.issuer,
                    crate::tls_bootstrap::render_sans(&status.subject_alt_names),
                    verdict.render(declared)
                )
            } else {
                format!("absent — {}", verdict.render(declared))
            }
        }
        Err(e) => {
            refuses.push("installed TLS certificate unreadable".to_string());
            format!("unreadable — REFUSES at next boot: {e}")
        }
    };
    let listener_tls = format!(
        "operator --tls-cert/--tls-key (unobservable from this process) or the local \
         certificate in {}/{}; a bind without either is refused, loopback included",
        key_dir
            .as_ref()
            .map_or_else(|_| "<key_dir>".to_string(), |d| d.display().to_string()),
        crate::tls_bootstrap::TLS_SUBDIR
    );
    let tls_profile_fact = match std::env::var_os(crate::tls::TLS_PROFILE_ENV) {
        Some(raw_os) => match raw_os
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 value"))
            .and_then(crate::tls::TlsProfile::parse)
        {
            Ok(p) => format!(
                "{} (provider=aws-lc-rs, preferred_kx={}, source=env)",
                p.as_str(),
                p.preferred_kx_group_name()
            ),
            Err(e) => {
                refuses.push(format!("invalid {} ({e})", crate::tls::TLS_PROFILE_ENV));
                format!("INVALID — REFUSES at next boot ({e})")
            }
        },
        None => match app_config.tls.as_ref().and_then(|t| t.profile.as_deref()) {
            Some(raw) => match crate::tls::TlsProfile::parse(raw) {
                Ok(p) => format!(
                    "{} (provider=aws-lc-rs, preferred_kx={}, source=config)",
                    p.as_str(),
                    p.preferred_kx_group_name()
                ),
                Err(e) => {
                    refuses.push(format!("invalid [tls].profile ({e})"));
                    format!("INVALID — REFUSES at next boot ({e})")
                }
            },
            None => {
                let p = crate::tls::TlsProfile::default();
                format!(
                    "{} (provider=aws-lc-rs, preferred_kx={}, source=default)",
                    p.as_str(),
                    p.preferred_kx_group_name()
                )
            }
        },
    };
    let verdict = if refuses.is_empty() {
        "boots with in-process TLS only (a plaintext listener is refused)".to_string()
    } else {
        format!("REFUSES at next boot: {}", refuses.join(", "))
    };
    let severity = if !refuses.is_empty() || webhook_plaintext > 0 {
        Severity::Critical
    } else if !egress.is_empty() || leaf_warning {
        Severity::Warning
    } else {
        Severity::Info
    };
    // #9367 V-5 — with a forward URL configured, whether the forwarder will
    // send a per-agent key: set / unset only (never the path or the key).
    let forward_key_file = forward_agent_key_file_fact(
        app_config.mcp_federation_forward_url.as_deref(),
        std::env::var_os(crate::agent_key_file::AGENT_API_KEY_FILE_ENV).as_deref(),
    );
    let mut facts = vec![
        ("mandate".into(), MANDATE.to_string()),
        ("listener_tls".into(), listener_tls),
        ("tls_profile".into(), tls_profile_fact),
        ("local_tls_material".into(), local_tls_material),
        ("require_tls_token".into(), token),
        ("downgrade_paths_armed".into(), downgrade_paths),
        (
            crate::config::shape::detector::SIGNAL_MCP_FEDERATION_FORWARD.into(),
            forward_url,
        ),
    ];
    if let Some(fact) = forward_key_file {
        facts.push(("mcp_forward_agent_key_file".into(), fact));
    }
    facts.extend([
        ("store_url_sslmode".into(), store_url_sslmode),
        ("webhook_plaintext_targets".into(), webhook_targets),
        ("llm_egress_plaintext".into(), llm_egress),
        ("boot_verdict".into(), verdict),
    ]);
    let note = (severity != Severity::Info).then(|| {
        format!(
            "{ISSUE_TAG}: {MANDATE} — a plaintext listener, peer, webhook target, MCP forward \
             URL or PostgreSQL socket is refused, loopback included; provide --tls-cert / \
             --tls-key, https:// targets and sslmode={PG_SSLMODE_FLOOR}. `ai-memory doctor` \
             is the pre-upgrade detector: run it BEFORE upgrading to learn what will refuse."
        )
    });
    ReportSection {
        name: SECTION_TRANSIT_ENCRYPTION.into(),
        severity,
        facts,
        note,
    }
}

/// v1.0.0 #3124 — render the unstamped-owner census for one backend.
///
/// Severity contract (vote constraint 2): `Info` when both live counts are 0;
/// `Warning` when unstamped / malformed rows exist under the default
/// `AI_MEMORY_UNSTAMPED_MUTATION=warn`; `Critical` when they exist under
/// `refuse` (every caller-scoped mutation of those rows is now refused). A
/// census that could not be read is `Critical` — never reported as 0.
pub(super) fn section_unstamped_owners_3124(
    census: Result<crate::identity::owner_stamp::UnstampedCensus>,
    backend: &str,
) -> ReportSection {
    use crate::identity::owner_stamp::{CENSUS_REMEDY, ENV_UNSTAMPED_MUTATION, mode};
    let posture = mode();
    let raw_env = std::env::var(ENV_UNSTAMPED_MUTATION).ok();
    let mut facts = vec![
        ("backend".into(), backend.to_string()),
        (
            "unstamped_mutation_mode".into(),
            posture.as_str().to_string(),
        ),
    ];
    if let Some(raw) = raw_env.as_deref()
        && !crate::identity::owner_stamp::is_recognised_token(raw)
    {
        facts.push((
            "unrecognised_value".into(),
            format!("{raw:?} (boot refuses this value; accepted: warn | refuse)"),
        ));
    }
    let c = match census {
        Ok(c) => c,
        Err(e) => {
            facts.push(("error".into(), format!("{e:#}")));
            return ReportSection {
                name: SECTION_UNSTAMPED_OWNERS.into(),
                severity: Severity::Critical,
                facts,
                note: Some("the unstamped-owner census could not be read".into()),
            };
        }
    };
    facts.push(("unstamped_rows".into(), c.unstamped.to_string()));
    facts.push(("malformed_owner_rows".into(), c.malformed.to_string()));
    facts.push((
        "archived_unstamped_rows".into(),
        c.archived_unstamped.to_string(),
    ));
    let affected = c.unstamped.saturating_add(c.malformed);
    let (severity, note) = if affected == 0 {
        (Severity::Info, None)
    } else if posture.refuses() {
        (
            Severity::Critical,
            Some(format!(
                "{affected} live row(s) carry no provable owner and every caller-scoped \
                 mutation of them is REFUSED under {ENV_UNSTAMPED_MUTATION}=refuse — {CENSUS_REMEDY}"
            )),
        )
    } else {
        (
            Severity::Warning,
            Some(format!(
                "{affected} live row(s) carry no provable owner; under the default \
                 {ENV_UNSTAMPED_MUTATION}=warn any caller may mutate the unstamped ones \
                 (each admission WARNs) — {CENSUS_REMEDY}"
            )),
        )
    };
    ReportSection {
        name: SECTION_UNSTAMPED_OWNERS.into(),
        severity,
        facts,
        note,
    }
}

/// #4285 — render the corrupt-governance-standard census for one backend.
/// `Info` when none; `Critical` listing EVERY corrupt standard otherwise (each
/// resolves as SEVERED: the Owner floor, which can only ever TIGHTEN — a policy
/// that meant stricter than Owner is degraded to Owner until repaired). A
/// census that could not be read is `Critical`, never reported as none.
pub(super) fn section_corrupt_governance_4285(
    census: Result<Vec<crate::storage::CorruptStandard>>,
    backend: &str,
) -> ReportSection {
    let mut facts = vec![("backend".into(), backend.to_string())];
    let corrupt = match census {
        Ok(c) => c,
        Err(e) => {
            facts.push(("error".into(), format!("{e:#}")));
            return ReportSection {
                name: SECTION_CORRUPT_GOVERNANCE.into(),
                severity: Severity::Critical,
                facts,
                note: Some("the corrupt governance standard census could not be read".into()),
            };
        }
    };
    facts.push(("corrupt_standards".into(), corrupt.len().to_string()));
    if corrupt.is_empty() {
        return ReportSection {
            name: SECTION_CORRUPT_GOVERNANCE.into(),
            severity: Severity::Info,
            facts,
            note: None,
        };
    }
    for c in &corrupt {
        facts.push((
            format!("corrupt::{}", c.namespace),
            format!("standard {}: {}", c.standard_id, c.error),
        ));
    }
    ReportSection {
        name: SECTION_CORRUPT_GOVERNANCE.into(),
        severity: Severity::Critical,
        facts,
        note: Some(format!(
            "{} namespace governance standard(s) carry a metadata.governance blob that does not \
             deserialize; each resolves as SEVERED (write/promote/delete floored to Owner, \
             #2503/#4285) — a policy that meant stricter than Owner (approve/consensus) is \
             degraded to Owner until repaired. Re-run `memory_namespace_set_standard` for each.",
            corrupt.len()
        )),
    }
}

/// v1.0.0 #3717 — the key posture in plain language: for every role the
/// declared shape needs, its typed state (present / MISSING / PARTIAL
/// recoverable / PARTIAL private-half-lost / unreadable / operator-supplied),
/// the TLS leaf's expiry, and the command that fixes it — from the SAME
/// table `keys init` and `keys status` consume. Reads no key material.
pub(super) fn section_key_posture_3717(caller_agent_id: Option<&str>) -> ReportSection {
    use crate::keys::roles::{self, Need, Partial, RoleState};
    let mut facts = Vec::new();
    let mut note: Option<String> = None;
    let unresolved = |what: &str, e: &anyhow::Error, severity: Severity| ReportSection {
        name: SECTION_KEY_POSTURE.into(),
        severity,
        facts: vec![(what.into(), unresolved_fact(e))],
        note: None,
    };
    let app_config = if crate::config::skip_config() {
        crate::config::AppConfig::default()
    } else {
        crate::config::AppConfig::load_for_boot().unwrap_or_default()
    };
    let shape = app_config.effective_shape();
    let agent_id = match crate::identity::resolve_agent_id(caller_agent_id, None) {
        Ok(id) => id,
        Err(e) => return unresolved("agent_id", &e, Severity::Warning),
    };
    let dir = match crate::identity::keypair::resolved_default_key_dir_path() {
        Ok(dir) => dir,
        Err(e) => return unresolved("key_dir", &e, Severity::Warning),
    };
    let posture = match roles::observe(&dir, &agent_id, shape, &app_config) {
        Ok(p) => p,
        Err(e) => return unresolved("key_posture", &e, Severity::Critical),
    };
    let plan = roles::plan(&posture, &roles::PlanOptions::default());
    facts.push(("key_dir".into(), dir.display().to_string()));
    facts.push(("agent_id".into(), agent_id));
    facts.push((
        crate::models::field_names::SHAPE.into(),
        shape.config_line(),
    ));
    facts.push((
        roles::FIELD_RECOVERY_ENROLLED.into(),
        if posture.recovery_enrolled {
            "yes"
        } else {
            "no"
        }
        .into(),
    ));
    facts.push((
        "crypto_signature_suites".into(),
        format!(
            "active={}, supported={}",
            crate::identity::suite::active_signature_suite().as_str(),
            crate::identity::suite::SuiteId::all()
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ));
    facts.push((
        "crypto_hash_algorithm".into(),
        format!(
            "active={}, supported=sha256, sha384, sha512",
            crate::identity::hash_alg::active_hash_algorithm().as_str()
        ),
    ));
    let mut severity = Severity::Info;
    for (r, step) in posture.roles.iter().zip(&plan.steps) {
        let word = crate::cli::keys::state_word(r);
        match r.state {
            RoleState::Complete | RoleState::OperatorSupplied => {}
            RoleState::Absent if r.need == Need::NotRequired => {}
            RoleState::Absent | RoleState::Partial(Partial::Recoverable) => {
                severity = severity_max(severity, Severity::Warning);
                append_note(
                    &mut note,
                    &format!(
                        "{} is {word} ({}) — fix: {}",
                        r.id.label(),
                        r.why,
                        match step.action {
                            roles::Action::CannotMint => step.reason.clone(),
                            _ => r
                                .mint_command
                                .clone()
                                .unwrap_or_else(|| step.reason.clone()),
                        }
                    ),
                );
            }
            RoleState::Partial(Partial::LostPrivate | Partial::Unreadable) => {
                severity = severity_max(severity, Severity::Critical);
                append_note(&mut note, &format!("{} {word}: {}", r.id.label(), r.detail));
            }
        }
        if let Some(days) = r.expires_in_days.filter(|d| *d < 0) {
            severity = severity_max(severity, Severity::Critical);
            append_note(
                &mut note,
                &format!(
                    "tls certificate EXPIRED {} day(s) ago — the next boot REFUSES; fix: {}",
                    -days,
                    crate::transit_encryption::REMEDY_TLS_RENEW
                ),
            );
        } else if let Some(days) = r
            .expires_in_days
            .filter(|d| *d <= crate::tls_bootstrap::RENEWAL_WINDOW_DAYS)
        {
            severity = severity_max(severity, Severity::Warning);
            append_note(
                &mut note,
                &format!(
                    "tls certificate expires in {days} day(s) — a locally minted leaf renews \
                     at the next boot; operator material: {}",
                    crate::transit_encryption::REMEDY_TLS_RENEW
                ),
            );
        }
        facts.push((r.id.label().into(), format!("{word} — {}", r.purpose)));
    }
    if let Some(text) = roles::loose_text(&posture) {
        severity = severity_max(severity, Severity::Critical);
        append_note(&mut note, &text.replace('\n', " "));
    }
    ReportSection {
        name: SECTION_KEY_POSTURE.into(),
        severity,
        facts,
        note,
    }
}

/// Probe for [`section_transit_encryption_3705`].
pub(super) struct TransitEncryptionProbe<'a>(pub(super) Option<&'a rusqlite::Connection>);

impl DiagnosticProbe for TransitEncryptionProbe<'_> {
    fn run(&self) -> ReportSection {
        section_transit_encryption_3705(self.0)
    }
}

/// Probe for [`section_key_posture_3717`].
pub(super) struct KeyPostureProbe<'a>(pub(super) Option<&'a str>);

impl DiagnosticProbe for KeyPostureProbe<'_> {
    fn run(&self) -> ReportSection {
        section_key_posture_3717(self.0)
    }
}

/// v1.1.0 `M-13` (`CV-B1`, #10765) — report whether anti-echo independent
/// corroboration is hard-enforced (`asi-hard` or federated/multi-node) or
/// running in advisory local-singleton mode with a loud notice.
#[must_use]
pub(super) fn section_m13_anti_echo_posture(
    is_asi_hard: bool,
    is_federated_or_multi_node: bool,
) -> ReportSection {
    use ai_memory_core::models::verifier_kind::QuorumProfile;

    let profile = QuorumProfile::for_deployment(is_asi_hard, is_federated_or_multi_node);
    let (severity, mode_label, note) = if profile.is_hard_enforced() {
        (
            Severity::Info,
            "hard_enforced",
            Some(
                "M-13 anti-echo quorum is hard-enforced: unattested model_family \
                 claims count 0, same canonical_model_family collapses to 1, and \
                 each verifier_pubkey contributes at most 1 vote."
                    .to_string(),
            ),
        )
    } else {
        (
            Severity::Warning,
            "advisory_local_singleton",
            Some(
                "ADVISORY: local singleton SQLite deployment does not hard-enforce \
                 model_attestations on distinct_model_family claims. Same \
                 canonical_model_family still collapses to 1, missing model_family \
                 earns weight 0.0, and each verifier_pubkey contributes at most 1 vote. \
                 Enable asi-hard or federated posture for hard enforcement."
                    .to_string(),
            ),
        )
    };
    ReportSection {
        name: super::probe::SECTION_M13_ANTI_ECHO.into(),
        severity,
        facts: vec![
            ("profile".into(), mode_label.into()),
            ("asi_hard".into(), is_asi_hard.to_string()),
            (
                "federated_or_multi_node".into(),
                is_federated_or_multi_node.to_string(),
            ),
            (
                "hard_enforced".into(),
                profile.is_hard_enforced().to_string(),
            ),
            (
                "requires_doctor_notice".into(),
                profile.requires_loud_doctor_notice().to_string(),
            ),
        ],
        note,
    }
}

#[cfg(test)]
pub(super) use audit_sections::{section_audit_trail_3975_with, section_logging_pipeline_3651};

#[cfg(test)]
mod m13_doctor_tests {
    use super::*;

    #[test]
    fn m13_anti_echo_posture_hard_on_vs_advisory_notice() {
        let hard_asi = section_m13_anti_echo_posture(true, false);
        assert_eq!(hard_asi.severity, Severity::Info);
        assert!(
            hard_asi
                .facts
                .iter()
                .any(|(k, v)| k == "profile" && v == "hard_enforced")
        );

        let hard_fed = section_m13_anti_echo_posture(false, true);
        assert_eq!(hard_fed.severity, Severity::Info);
        assert!(
            hard_fed
                .facts
                .iter()
                .any(|(k, v)| k == "hard_enforced" && v == "true")
        );

        let advisory = section_m13_anti_echo_posture(false, false);
        assert_eq!(advisory.severity, Severity::Warning);
        assert!(
            advisory
                .facts
                .iter()
                .any(|(k, v)| k == "profile" && v == "advisory_local_singleton")
        );
        assert!(
            advisory
                .note
                .as_deref()
                .is_some_and(|n| n.contains("ADVISORY"))
        );
    }
}
