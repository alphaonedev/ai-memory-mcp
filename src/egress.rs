// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #1963 (R68 / D14) — inference-plane egress-class gate + signed
//! refusals.
//!
//! ## What this is
//!
//! The substrate ships bytes off-host through several distinct lanes.
//! [`EgressClass`] is the D14 taxonomy that NAMES those lanes so a gate
//! decision or an audit row can carry the class it applies to. #1963
//! extends the substrate's default-deny-able egress posture — previously
//! wired only on the webhook (SSRF-guarded), federation (peer-enrollment),
//! and forensic-export (secret-screened) lanes — to the **inference
//! plane**: the outbound POSTs that ship memory content to an LLM /
//! embedding vendor at the semantic / smart tiers ([`EgressClass::InferenceLlm`]
//! and [`EgressClass::InferenceEmbedding`]).
//!
//! ## The knob
//!
//! [`ENV_INFERENCE_EGRESS`] (`AI_MEMORY_INFERENCE_EGRESS`) selects the
//! posture:
//!
//! - `allow` (compiled default) — any resolved inference target is
//!   permitted (byte-identical to pre-#1963 behaviour).
//! - `loopback-only` — only loopback / localhost inference targets are
//!   permitted (local Ollama / self-hosted TEI on `127.0.0.1`); an
//!   external-vendor target is REFUSED.
//! - `deny` — every inference-plane egress is REFUSED (the keyword-only
//!   posture: no memory content ever leaves the host for inference).
//!
//! The `asi-hard` procurement posture (#1961, [`crate::security_profile`])
//! does NOT force this knob today — inference egress is a deployment
//! choice (a hardened deployment that still runs a local Ollama wants
//! `loopback-only`, one that is fully air-gapped wants `deny`), so the
//! `asi-hard` config TEMPLATE (`docs/deploy/`, #1962) sets it explicitly
//! rather than the posture pinning a single value.
//!
//! ## Enforced vs advisory
//!
//! - **ENFORCED (hard).** When the gate refuses, the inference client is
//!   NOT constructed at the boot chokepoints ([`crate::daemon_runtime::build_llm_client`],
//!   [`crate::daemon_runtime::build_embedder`], and the MCP stdio init in
//!   `src/mcp/mod.rs`). A `None` client means no memory content can be
//!   POSTed to the refused vendor — the enforcement is the absence of the
//!   egress path, not a per-request check that could be bypassed.
//! - **ADVISORY / best-effort (the audit row).** The signed refusal
//!   ([`emit_inference_egress_refusal`]) is appended to the append-only
//!   `signed_events` chain when a db connection is reachable at the boot
//!   site; it is substrate-emitted (daemon-signed when a key is enrolled,
//!   else `unsigned`), mirroring the `reflection.decorrelation_refused`
//!   precedent. If the db cannot be opened at that moment the enforcement
//!   still holds (client stays `None`); only the audit row is skipped with
//!   a WARN. Ephemeral CLI one-shots that do not hold a daemon db handle
//!   log the WARN without an audit row.

mod admission;
mod audit;
mod policy;

pub use admission::{
    PinnedTarget, admit_inference_target, evaluate_inference_egress,
    evaluate_inference_egress_resolved, target_is_loopback,
};
pub use audit::emit_inference_egress_refusal;
pub(crate) use audit::{audit_refusal_on, emit_unrecorded};
pub use policy::{
    ENV_INFERENCE_EGRESS, EgressClass, EgressDecision, InferenceEgressMode, NO_DECISION_REASON,
    refusal_of, resolve_inference_egress_mode,
};

/// #4121 — why [`admitted_blocking_client`] produced no client.
#[derive(Debug)]
pub enum AdmittedClientError {
    /// The posture refused the target: no client was built, no connection
    /// was opened and no credential was attached.
    Refused {
        /// The posture in force when the target was refused.
        mode: InferenceEgressMode,
        /// The refusal reason (never embeds the target URL).
        reason: String,
    },
    /// The posture admitted the target but the client could not be built.
    Build(reqwest::Error),
}

/// #4121 — the admission funnel for a blocking inference client built
/// outside the boot chokepoints (the `doctor` reachability probes). It
/// resolves the `AI_MEMORY_INFERENCE_EGRESS` posture, admits `url` under it
/// BEFORE any client exists, and under `internal-only` pins the resolved
/// addresses with proxies off, exactly like `llm::apply_internal_egress_pin`.
/// Redirects are never followed, so an admitted endpoint cannot bounce the
/// probe (or its key) to a target the posture would refuse.
///
/// # Errors
/// [`AdmittedClientError::Refused`] when the posture refuses `url` (an
/// admission error that carries no refusal also fails closed here);
/// [`AdmittedClientError::Build`] when reqwest cannot build the client.
pub fn admitted_blocking_client(
    class: EgressClass,
    url: &str,
    timeout: std::time::Duration,
) -> std::result::Result<reqwest::blocking::Client, AdmittedClientError> {
    let mode = resolve_inference_egress_mode();
    let pin = match admit_inference_target(mode, class, url) {
        Ok(pin) => pin,
        Err(EgressDecision::Refuse { reason, .. }) => {
            return Err(AdmittedClientError::Refused { mode, reason });
        }
        Err(EgressDecision::Allow) => {
            return Err(AdmittedClientError::Refused {
                mode,
                reason: NO_DECISION_REASON.to_string(),
            });
        }
    };
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(pin) = pin {
        builder = builder.resolve_to_addrs(&pin.host, &pin.addrs).no_proxy();
    }
    builder.build().map_err(AdmittedClientError::Build)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    // v1.0.0 FBL-14 (T3 security posture) regression: a SET-but-unrecognised
    // `AI_MEMORY_INFERENCE_EGRESS` value must NOT silently WIDEN egress to
    // `Allow`. A restriction-intending operator who typos the token (e.g.
    // `deny-all`, `denied`, `local-only`) must fail CLOSED to the
    // most-restrictive-safe posture `Deny`, never re-open memory-content
    // egress to external vendors. The UNSET arm stays byte-identical-legacy
    // `Allow` so a deployment that never opted in is unaffected.
    #[test]
    fn unrecognised_token_fails_closed_to_deny_not_allow_fbl_14() {
        // Serialize with the crate-canonical env guard so a concurrent
        // env-reading test cannot observe our mutation.
        let _guard = crate::config::test_env_lock();

        // Snapshot + restore the prior value so we leave the env pristine.
        let prior = std::env::var(ENV_INFERENCE_EGRESS).ok();
        let restore = |prior: &Option<String>| {
            // SAFETY: serialized by `test_env_lock`; no other thread mutates
            // the process env concurrently (mirrors the crate's env-test
            // convention, e.g. `src/config.rs` / `src/security_profile.rs`).
            match prior {
                Some(v) => unsafe { std::env::set_var(ENV_INFERENCE_EGRESS, v) },
                None => unsafe { std::env::remove_var(ENV_INFERENCE_EGRESS) },
            }
        };

        // Several plausible typos of a RESTRICTION intent — each must fail
        // CLOSED to `Deny`, and in particular must NOT resolve to `Allow`.
        for typo in ["deny-all", "denied", "local-only", "loopbackonly", "xyzzy"] {
            // SAFETY: serialized by `test_env_lock` (see above).
            unsafe { std::env::set_var(ENV_INFERENCE_EGRESS, typo) };
            let resolved = resolve_inference_egress_mode();
            assert_eq!(
                resolved,
                InferenceEgressMode::Deny,
                "unrecognised token {typo:?} must fail CLOSED to Deny (FBL-14)"
            );
            assert_ne!(
                resolved,
                InferenceEgressMode::Allow,
                "unrecognised token {typo:?} must NEVER widen to Allow (FBL-14)"
            );
        }

        // A recognised token still resolves normally (the typo path is the
        // only behaviour change).
        // SAFETY: serialized by `test_env_lock` (see above).
        unsafe { std::env::set_var(ENV_INFERENCE_EGRESS, "loopback-only") };
        assert_eq!(
            resolve_inference_egress_mode(),
            InferenceEgressMode::LoopbackOnly
        );

        // The UNSET arm keeps the byte-identical-legacy Allow default.
        // SAFETY: serialized by `test_env_lock` (see above).
        unsafe { std::env::remove_var(ENV_INFERENCE_EGRESS) };
        assert_eq!(resolve_inference_egress_mode(), InferenceEgressMode::Allow);

        restore(&prior);
    }

    // ─── PR #9175 r2 D-M1: the audit append opens through the funnel ───────

    /// The probe target every #9175 audit-open test refuses.
    const AUDIT_OPEN_TARGET: &str = "https://llm.example.invalid/v1";
    /// The posture reason every #9175 audit-open test records.
    const AUDIT_OPEN_REASON: &str = "posture refused (#9175 fixture)";

    /// A fresh directory under `.local-runs` (no-/tmp HARD RULE) that holds
    /// only the database the test names.
    fn audit_open_scratch(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".local-runs")
            .join(format!(
                "egress-audit-open-9175-{tag}-{}",
                uuid::Uuid::new_v4()
            ));
        std::fs::create_dir_all(&dir).expect("mkdir scratch");
        let db = dir.join("audit.db");
        (dir, db)
    }

    /// A migrated database at the current schema, closed.
    fn audit_open_current_db(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let (dir, db) = audit_open_scratch(tag);
        drop(crate::db::open(&db).expect("create current db"));
        (dir, db)
    }

    /// Re-stamp `db` to `version` through a raw test-only connection.
    fn audit_open_plant_stamp(db: &std::path::Path, version: i64) {
        let conn = Connection::open(db).expect("raw reopen to plant stamp");
        conn.execute("DELETE FROM schema_version", [])
            .expect("clear stamp");
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![version],
        )
        .expect("plant stamp");
    }

    /// `egress.inference_refused` rows in `db`, read without the funnel. The
    /// counter opens read-write WITHOUT create so that, as the last
    /// connection, it removes the `-wal` / `-shm` sidecars it made on close
    /// (a read-only connection cannot), leaving the directory listing for the
    /// funnel open to account for.
    fn audit_open_refusal_rows(db: &std::path::Path) -> i64 {
        let conn = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .expect("raw reopen without create");
        conn.query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            [crate::signed_events::event_types::EGRESS_INFERENCE_REFUSED],
            |r| r.get(0),
        )
        .expect("count refusal rows")
    }

    /// The sorted file names in `dir` (sidecars included).
    fn audit_open_listing(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read scratch dir")
            .map(|e| {
                e.expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// The exact NOT-recorded line a refused audit open returns (#9175 D-L2).
    fn audit_open_unrecorded_line(err: &str) -> String {
        format!(
            "inference-egress signed refusal NOT recorded (db open failed) for {} target={}: {err}",
            EgressClass::InferenceLlm.as_str(),
            crate::url_display::url_origin(AUDIT_OPEN_TARGET)
        )
    }

    /// The exact schema-ahead refusal text the funnel renders for `db`.
    fn audit_open_ahead_text(db: &std::path::Path, observed: i64) -> String {
        crate::storage::schema_guard::render(
            observed,
            crate::storage::migrations::current_schema_version(),
            crate::storage::schema_guard::BACKEND_SQLITE,
            &db.display().to_string(),
        )
    }

    /// Run the audited refusal on a database the funnel must refuse, and
    /// prove it wrote nothing: zero rows, identical bytes, identical files,
    /// and the exact NOT-recorded line naming `expected_err`.
    fn assert_audit_open_writes_nothing(
        dir: &std::path::Path,
        db: &std::path::Path,
        case: &str,
        expected_err: &str,
    ) {
        let bytes_before = std::fs::read(db).expect("read db bytes");
        let files_before = audit_open_listing(dir);
        let rows_before = audit_open_refusal_rows(db);
        let unrecorded = crate::storage::egress_audit::refuse_inference_egress_audited_existing(
            db,
            EgressClass::InferenceLlm,
            AUDIT_OPEN_TARGET,
            AUDIT_OPEN_REASON,
        );
        assert_eq!(
            unrecorded.as_deref(),
            Some(audit_open_unrecorded_line(expected_err).as_str()),
            "#9175 D-L2 {case}: the exact NOT-recorded line is returned"
        );
        assert_eq!(
            audit_open_refusal_rows(db),
            rows_before,
            "#9175 D-M1 {case}: the refused audit open appends ZERO rows"
        );
        assert_eq!(
            std::fs::read(db).expect("re-read db bytes"),
            bytes_before,
            "#9175 D-M1 {case}: the database file bytes are unchanged"
        );
        assert_eq!(
            audit_open_listing(dir),
            files_before,
            "#9175 D-M1 {case}: no file or -wal/-shm sidecar is created"
        );
    }

    #[test]
    fn audit_open_refuses_schema_ahead_with_zero_rows_9175() {
        crate::storage::schema_guard::with_hatch(None, || {
            let (dir, db) = audit_open_current_db("ahead");
            let ahead = crate::storage::migrations::current_schema_version() + 1;
            audit_open_plant_stamp(&db, ahead);
            let expected = audit_open_ahead_text(&db, ahead);
            assert_audit_open_writes_nothing(&dir, &db, "schema ahead", &expected);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn audit_open_refuses_hatched_schema_ahead_with_zero_rows_9175() {
        let ahead = crate::storage::migrations::current_schema_version() + 1;
        let hatch = ahead.to_string();
        crate::storage::schema_guard::with_hatch(Some(&hatch), || {
            let (dir, db) = audit_open_current_db("hatched");
            audit_open_plant_stamp(&db, ahead);
            let expected = audit_open_ahead_text(&db, ahead);
            assert_audit_open_writes_nothing(&dir, &db, "schema ahead under the hatch", &expected);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn audit_open_refuses_schema_behind_with_zero_rows_9175() {
        crate::storage::schema_guard::with_hatch(None, || {
            let (dir, db) = audit_open_current_db("behind");
            let behind = crate::storage::migrations::current_schema_version() - 1;
            audit_open_plant_stamp(&db, behind);
            let expected = crate::storage::schema_guard::SchemaBehindReadOnly::new(
                behind,
                crate::storage::schema_guard::BACKEND_SQLITE,
                &db.display().to_string(),
            )
            .detail;
            assert_audit_open_writes_nothing(&dir, &db, "schema behind", &expected);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn audit_open_missing_database_creates_no_file_9175() {
        let (dir, db) = audit_open_scratch("missing");
        assert!(audit_open_listing(&dir).is_empty(), "scratch starts empty");
        let unrecorded = crate::storage::egress_audit::refuse_inference_egress_audited_existing(
            &db,
            EgressClass::InferenceLlm,
            AUDIT_OPEN_TARGET,
            AUDIT_OPEN_REASON,
        );
        let expected = format!(
            "{}: {}",
            crate::storage::connection::MISSING_DATABASE_REFUSAL,
            db.display()
        );
        assert_eq!(
            unrecorded.as_deref(),
            Some(audit_open_unrecorded_line(&expected).as_str()),
            "#9175 D-L2 missing: the exact NOT-recorded line is returned"
        );
        assert!(
            audit_open_listing(&dir).is_empty(),
            "#9175 D-M1 missing: no database file and no -wal/-shm sidecar is created: {:?}",
            audit_open_listing(&dir)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_open_current_database_appends_one_signed_row_9175() {
        crate::storage::schema_guard::with_hatch(None, || {
            let (dir, db) = audit_open_current_db("current");
            assert_eq!(audit_open_refusal_rows(&db), 0, "fresh db has no row");
            let unrecorded = crate::storage::egress_audit::refuse_inference_egress_audited_existing(
                &db,
                EgressClass::InferenceLlm,
                AUDIT_OPEN_TARGET,
                AUDIT_OPEN_REASON,
            );
            assert_eq!(unrecorded, None, "#9175 D-L2 current: the row was recorded");
            assert_eq!(
                audit_open_refusal_rows(&db),
                1,
                "#9175 D-M1 current: exactly one signed refusal row"
            );
            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
