// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3709 item 1 — **zero-config TLS on first boot.**
//!
//! Operator directive (2026-09-13): *"make the data encryption in transit
//! configuration and setup end user and admin easy."* #3705 makes plaintext
//! impossible; this module makes the encrypted path free: a fresh install
//! with no flags and no environment generates a local certificate authority
//! and a server certificate, writes them with correct permissions into the
//! key directory, and serves TLS. The bundled clients (`doctor --remote`,
//! the MCP → daemon forward) trust that CA because the same installation
//! wrote it. A developer on a laptop never types a TLS flag and never sees
//! plaintext.
//!
//! ## Two constraints that are not tradeable (#3709)
//!
//! - **Automatic generation is not automatic trust.** The local CA is right
//!   where the same installation is both issuer and truster. It is NEVER a
//!   licence to trust an unknown federation peer's certificate — peer trust
//!   stays an explicit act (`--quorum-ca-cert`, fingerprint pins, the
//!   allowlist). Nothing here touches the federation client's roots
//!   (#2448's accept-any closure stands).
//! - **No silent downgrade, ever.** If generation, renewal or loading
//!   fails, boot REFUSES (with the command that resolves it, #3709 item 5);
//!   it never falls back to plaintext to stay available.
//!
//! ## Material and lifetimes
//!
//! `<key_dir>/tls/` (0700): `local-ca.pem` + `local-ca.key` (0600) and
//! `server.pem` + `server.key` (0600). The CA lives
//! [`CA_LIFETIME_DAYS`]; the leaf lives [`LEAF_LIFETIME_DAYS`] and is
//! re-issued from the CA automatically whenever boot (or the daily renewal
//! tick) finds it inside [`RENEWAL_WINDOW_DAYS`] of expiry, or its subject
//! alternative names no longer cover the bind host. Under fail-closed an
//! expired certificate is an outage, so the renewal path ships with the
//! refusal, not after it. Expiry is read from the certificate itself, never
//! from a sidecar (derive state from the artefact).

mod cert;
mod import;
mod local;
mod renewal;
mod types;
mod verdict;

#[cfg(test)]
mod tests_import;

pub use cert::{
    leaf_status, local_ca_certificate, local_ca_pem, operator_material_present, render_sans,
};
pub use import::{ImportReport, import_operator_material};
pub use local::ensure_local_tls;
pub use local::ensure_local_tls_reported;
pub use renewal::renewal_tick;
pub use types::{
    CA_LIFETIME_DAYS, LEAF_LIFETIME_DAYS, LOCAL_CA_CERT_FILE, LOCAL_CA_KEY_FILE, LeafStatus,
    LocalTls, OPERATOR_CA_CERT_FILE, Outcome, RENEWAL_CHECK_INTERVAL_SECS, RENEWAL_WINDOW_DAYS,
    SERVER_CERT_FILE, SERVER_KEY_FILE, SOURCE_LOCAL_CA, SOURCE_OPERATOR_SUPPLIED, TLS_SUBDIR,
    leaf_subject_alt_names, local_tls_dir,
};
pub use verdict::{ListenerVerdict, listener_verdict};

#[cfg(test)]
use renewal::{RenewalTick, reissued_tick, renewal_tick_message};
#[cfg(test)]
use std::path::{Path, PathBuf};
pub(crate) type NotDurableReport = types::NotDurableReport;
#[cfg(test)]
use types::{MODE_PRIVATE, MODE_PUBLIC, write_private};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::cert::leaf_status;
    use super::import::import_operator_material;
    use super::local::ensure_local_tls;
    use super::renewal::{RenewalTick, reissued_tick, renewal_tick, renewal_tick_message};
    use super::tests_import::{OperatorPki, sandbox, tls_dir_listing};
    use super::types::{
        LOCAL_CA_CERT_FILE, LOCAL_CA_KEY_FILE, NotDurableReport, OPERATOR_CA_CERT_FILE, Outcome,
        SERVER_CERT_FILE, SERVER_KEY_FILE, TLS_SUBDIR, now,
    };

    /// Clears the thread's seam state on every exit of a test.
    struct SeamReset;

    impl Drop for SeamReset {
        fn drop(&mut self) {
            crate::durability::snapshot_fs::seam::reset();
        }
    }

    /// #10214 (the #10254 class): a failed directory fsync at any point of
    /// the first boot never stops the sequence. Every file of the CA and the
    /// leaf is written, the boot reports "written, not confirmed durable",
    /// and the next boot reuses the complete material.
    #[test]
    fn first_boot_dir_sync_failure_finishes_ca_and_leaf_10214() {
        use crate::durability::snapshot_fs::seam;
        const NOT_DURABLE: &str = "is written but not confirmed durable";
        let _reset = SeamReset;
        let clean = {
            let tmp = sandbox();
            seam::reset();
            ensure_local_tls(tmp.path(), "127.0.0.1").expect("clean first boot");
            seam::take_dir_syncs().len()
        };
        assert!(
            clean >= 4,
            "a first boot publishes four files, synced {clean} times"
        );
        for nth in 1..=u32::try_from(clean).expect("a handful of directory syncs") {
            let tmp = sandbox();
            seam::reset();
            seam::inject_step_errno_at(seam::Step::DirSync, seam::ERRNO_EIO, nth);
            let err = ensure_local_tls(tmp.path(), "127.0.0.1")
                .expect_err("a file not confirmed durable is reported");
            seam::reset();
            assert!(
                err.downcast_ref::<NotDurableReport>().is_some(),
                "sync {nth}: the typed report, got {err:#}"
            );
            assert!(
                format!("{err:#}").contains(NOT_DURABLE),
                "sync {nth}: {err:#}"
            );
            let dir = tmp.path().join(TLS_SUBDIR);
            for file in [
                SERVER_CERT_FILE,
                SERVER_KEY_FILE,
                LOCAL_CA_CERT_FILE,
                LOCAL_CA_KEY_FILE,
            ] {
                assert!(dir.join(file).exists(), "sync {nth}: {file} is written");
            }
            let again = ensure_local_tls(tmp.path(), "127.0.0.1").expect("next boot");
            assert_eq!(
                again.outcome,
                Outcome::Reused,
                "sync {nth}: the material on disk is complete"
            );
        }
    }

    // ---- #10292: callers of the reported outcome ------------------------------

    /// The listener `reload` serves, as a pointer to compare across a tick.
    fn served(reload: &axum_server::tls_rustls::RustlsConfig) -> *const rustls::ServerConfig {
        std::sync::Arc::as_ptr(&reload.get_inner())
    }

    /// A listener config loaded from the local leaf under `key_dir`.
    async fn local_listener(key_dir: &Path) -> axum_server::tls_rustls::RustlsConfig {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls = ensure_local_tls(key_dir, "127.0.0.1").expect("first boot");
        crate::tls::load_rustls_config(&tls.cert_path, &tls.key_path)
            .await
            .expect("the listener loads the local leaf")
    }

    /// #10292 — a renewal whose leaf is written but not confirmed durable is
    /// the complete after-state: the tick reloads the listener (it now
    /// serves the new leaf), returns `ReloadedNotDurable`, never `Failed`,
    /// and the next tick reuses the leaf on disk.
    #[tokio::test(flavor = "current_thread")]
    async fn renewal_not_durable_reloads_the_listener_10292() {
        use crate::durability::snapshot_fs::seam;
        let _reset = SeamReset;
        let clean = {
            let tmp = sandbox();
            let reload = local_listener(tmp.path()).await;
            seam::reset();
            let tick = renewal_tick(&reload, tmp.path(), "10.1.2.3").await;
            assert_eq!(tick, RenewalTick::Reloaded, "a clean renewal is durable");
            seam::take_dir_syncs().len()
        };
        assert!(
            clean >= 2,
            "a leaf renewal publishes two files, synced {clean} times"
        );
        for nth in 1..=u32::try_from(clean).expect("a handful of directory syncs") {
            let tmp = sandbox();
            let reload = local_listener(tmp.path()).await;
            let before = served(&reload);
            seam::reset();
            seam::inject_step_errno_at(seam::Step::DirSync, seam::ERRNO_EIO, nth);
            let tick = renewal_tick(&reload, tmp.path(), "10.1.2.3").await;
            seam::reset();
            assert_eq!(tick, RenewalTick::ReloadedNotDurable, "sync {nth}");
            assert_ne!(
                served(&reload),
                before,
                "sync {nth}: the listener serves the new leaf"
            );
            let status = leaf_status(tmp.path()).expect("the leaf on disk parses");
            assert!(
                status.subject_alt_names.iter().any(|s| s == "10.1.2.3"),
                "sync {nth}: the renewed leaf is on disk"
            );
            let again = ensure_local_tls(tmp.path(), "10.1.2.3").expect("next tick's ensure");
            assert_eq!(
                again.outcome,
                Outcome::Reused,
                "sync {nth}: complete on disk"
            );
            let next = renewal_tick(&reload, tmp.path(), "10.1.2.3").await;
            assert_eq!(
                next,
                RenewalTick::Current,
                "sync {nth}: nothing left to renew"
            );
        }
    }

    /// #10292 — the other tick arms: nothing to renew is `Current`; an
    /// unusable key directory is `Failed` and the listener is untouched.
    #[tokio::test(flavor = "current_thread")]
    async fn renewal_tick_current_and_failed_arms_10292() {
        let tmp = sandbox();
        let reload = local_listener(tmp.path()).await;
        let before = served(&reload);
        assert_eq!(
            renewal_tick(&reload, tmp.path(), "127.0.0.1").await,
            RenewalTick::Current
        );
        assert_eq!(
            served(&reload),
            before,
            "nothing re-issued, nothing reloaded"
        );
        let not_a_dir = tmp.path().join("plain-file");
        std::fs::write(&not_a_dir, b"x").expect("plant a file");
        assert_eq!(
            renewal_tick(&reload, &not_a_dir, "127.0.0.1").await,
            RenewalTick::Failed
        );
        assert_eq!(
            served(&reload),
            before,
            "a failed tick keeps the certificate"
        );
    }

    /// #10214 (finding 5) — an operator import whose files are written but
    /// not confirmed durable reports the typed state (never success), the
    /// pair is installed and reads back as operator-supplied, and a rerun
    /// installs cleanly.
    #[test]
    fn import_dir_sync_failure_reports_and_installs_10214() {
        use crate::durability::snapshot_fs::seam;
        const NOT_DURABLE: &str = "is written but not confirmed durable";
        let _reset = SeamReset;
        let pki = OperatorPki::new();
        let (cert, key) = pki.leaf(&["memory.example.test"], now() + time::Duration::days(200));
        let import = |dir: &Path| {
            import_operator_material(
                dir,
                cert.as_bytes(),
                key.as_bytes(),
                Some(pki.ca_pem.as_bytes()),
                Some("memory.example.test"),
            )
        };
        let clean = {
            let tmp = sandbox();
            seam::reset();
            import(tmp.path()).expect("clean import");
            seam::take_dir_syncs().len()
        };
        assert!(
            clean >= 3,
            "an import publishes three files, synced {clean} times"
        );
        for nth in 1..=u32::try_from(clean).expect("a handful of directory syncs") {
            let tmp = sandbox();
            seam::reset();
            seam::inject_step_errno_at(seam::Step::DirSync, seam::ERRNO_EIO, nth);
            let got = import(tmp.path());
            seam::reset();
            let err = got.expect_err("a file not confirmed durable is reported");
            assert!(
                err.downcast_ref::<NotDurableReport>().is_some(),
                "sync {nth}: the typed report, got {err:#}"
            );
            assert!(
                format!("{err:#}").contains(NOT_DURABLE),
                "sync {nth}: {err:#}"
            );
            assert_eq!(
                tls_dir_listing(tmp.path()),
                vec![
                    OPERATOR_CA_CERT_FILE.to_string(),
                    SERVER_KEY_FILE.to_string(),
                    SERVER_CERT_FILE.to_string()
                ],
                "sync {nth}: every file is installed"
            );
            let status = leaf_status(tmp.path()).expect("the installed leaf parses");
            assert!(status.present && status.operator_supplied, "sync {nth}");
            import(tmp.path()).unwrap_or_else(|e| panic!("sync {nth}: a rerun installs: {e:#}"));
        }
    }

    /// A report holding one leaf file written but not confirmed durable.
    fn not_durable_report_10308(dir: &Path) -> NotDurableReport {
        let mut report = NotDurableReport::new();
        report.note(crate::models::fs_durability::Durability::NotDurable(
            crate::models::fs_durability::NotDurable::new(
                "server certificate",
                &dir.join(SERVER_CERT_FILE),
                dir,
                std::io::Error::from_raw_os_error(crate::durability::snapshot_fs::seam::ERRNO_EIO),
            ),
        ));
        report
    }

    /// Every [`RenewalTick`]; the `match` with no wildcard makes a new
    /// variant a compile error here until its row exists.
    fn all_ticks_10308() -> [RenewalTick; 7] {
        let all = [
            RenewalTick::Reloaded,
            RenewalTick::ReloadedNotDurable,
            RenewalTick::ReloadFailed,
            RenewalTick::ReloadFailedNotDurable,
            RenewalTick::InsideWindow,
            RenewalTick::Current,
            RenewalTick::Failed,
        ];
        for tick in all {
            match tick {
                RenewalTick::Reloaded
                | RenewalTick::ReloadedNotDurable
                | RenewalTick::ReloadFailed
                | RenewalTick::ReloadFailedNotDurable
                | RenewalTick::InsideWindow
                | RenewalTick::Current
                | RenewalTick::Failed => {}
            }
        }
        all
    }

    /// #10308 — the exact log text of every tick arm, hand-written from the
    /// remedy constant and the report's own words.
    #[test]
    fn renewal_tick_message_table_10308() {
        let tmp = sandbox();
        let report = not_durable_report_10308(tmp.path());
        let remedy = crate::transit_encryption::REMEDY_TLS_RENEW;
        for tick in all_ticks_10308() {
            let want = match tick {
                RenewalTick::Reloaded => Some(
                    "#3709: renewed the local server certificate and reloaded the listener"
                        .to_owned(),
                ),
                RenewalTick::ReloadedNotDurable => Some(format!(
                    "#3709: renewed, not confirmed durable: {report}; reloaded the listener \
                     (#10214)"
                )),
                RenewalTick::ReloadFailed => Some(format!(
                    "#3709: renewed the certificate but the listener could not reload it; \
                     restart the daemon or {remedy}"
                )),
                RenewalTick::ReloadFailedNotDurable => Some(format!(
                    "#3709: renewed, not confirmed durable: {report}; the listener could not \
                     reload it; restart the daemon or {remedy} (#10308)"
                )),
                RenewalTick::InsideWindow => Some(format!(
                    "#3709: the local server certificate is inside its renewal window; {remedy}"
                )),
                RenewalTick::Current => None,
                RenewalTick::Failed => Some(format!(
                    "#3709: certificate renewal FAILED; the listener keeps its current \
                     certificate and will REFUSE at the next boot once it expires — fix now: \
                     {remedy}"
                )),
            };
            assert_eq!(renewal_tick_message(tick, &report), want, "{tick:?}");
        }
        assert!(
            format!("{report}").contains("is written but not confirmed durable"),
            "{report}"
        );
    }

    /// #10308 — a re-issued leaf whose reload fails names the durability of
    /// its files: durable is `ReloadFailed`, not durable is
    /// `ReloadFailedNotDurable` with the report in its text. The reload
    /// outcome and the durability are reported apart on both reload arms.
    #[test]
    fn reload_failed_reports_durability_10308() {
        let tmp = sandbox();
        let not_durable = not_durable_report_10308(tmp.path());
        let durable = NotDurableReport::new();
        let refused = || Err(std::io::Error::other("the listener refused the pair"));
        // (reload succeeded, report not durable, expected tick)
        let rows: [(bool, bool, RenewalTick); 4] = [
            (true, false, RenewalTick::Reloaded),
            (true, true, RenewalTick::ReloadedNotDurable),
            (false, false, RenewalTick::ReloadFailed),
            (false, true, RenewalTick::ReloadFailedNotDurable),
        ];
        for (reloaded, is_not_durable, want) in rows {
            let report = if is_not_durable {
                &not_durable
            } else {
                &durable
            };
            let reload = if reloaded { Ok(()) } else { refused() };
            let tick = reissued_tick(reload, report, 90);
            assert_eq!(
                tick, want,
                "reloaded={reloaded} not_durable={is_not_durable}"
            );
            let text = renewal_tick_message(tick, report).expect("a re-issue logs");
            assert_eq!(
                text.contains(&format!("{not_durable}")),
                is_not_durable,
                "reloaded={reloaded}: {text}"
            );
        }
    }

    /// #10308 — an operator leaf inside its renewal window is never
    /// re-issued: the tick is `InsideWindow` with its exact text and the
    /// listener keeps its certificate; outside the window it is `Current`.
    #[tokio::test(flavor = "current_thread")]
    async fn renewal_tick_inside_window_10308() {
        const INSIDE_DAYS: i64 = 10;
        const OUTSIDE_DAYS: i64 = 200;
        let listener_dir = sandbox();
        let reload = local_listener(listener_dir.path()).await;
        let before = served(&reload);
        let pki = OperatorPki::new();
        for (days, want) in [
            (INSIDE_DAYS, RenewalTick::InsideWindow),
            (OUTSIDE_DAYS, RenewalTick::Current),
        ] {
            let tmp = sandbox();
            let (cert, key) =
                pki.leaf(&["memory.example.test"], now() + time::Duration::days(days));
            import_operator_material(tmp.path(), cert.as_bytes(), key.as_bytes(), None, None)
                .expect("operator import");
            let tick = renewal_tick(&reload, tmp.path(), "127.0.0.1").await;
            assert_eq!(tick, want, "{days} days left");
            assert_eq!(served(&reload), before, "{days} days: nothing reloaded");
        }
        assert_eq!(
            renewal_tick_message(RenewalTick::InsideWindow, &NotDurableReport::new()),
            Some(format!(
                "#3709: the local server certificate is inside its renewal window; {}",
                crate::transit_encryption::REMEDY_TLS_RENEW
            ))
        );
    }
}

// v1.0.0 #10310 — a later error keeps the durability report of the files
// written before it.
#[cfg(test)]
#[path = "tls_bootstrap_not_durable_10310_tests.rs"]
mod not_durable_10310_tests;
