// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared constants, core types, filesystem helpers, and clock utilities for
//! the local TLS bootstrap (`#3709`). Leaf module with no sibling imports.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use rcgen::{DistinguishedName, DnType};

pub(super) use crate::storage::snapshot_file::NotDurableReport;

/// Sub-directory of the key directory holding the local TLS material.
pub const TLS_SUBDIR: &str = "tls";
pub const LOCAL_CA_CERT_FILE: &str = "local-ca.pem";
pub const LOCAL_CA_KEY_FILE: &str = "local-ca.key";
pub const SERVER_CERT_FILE: &str = "server.pem";
pub const SERVER_KEY_FILE: &str = "server.key";
/// #3709 item 2 — the CA bundle an operator installs with `tls import --ca`
/// so the BUNDLED clients (`doctor --remote`, the MCP → daemon forward) can
/// verify an operator-supplied leaf. Public material (0644). Preferred over
/// [`LOCAL_CA_CERT_FILE`] by `local_ca_pem` when present.
pub const OPERATOR_CA_CERT_FILE: &str = "operator-ca.pem";
/// The one word for material `ai-memory tls import` (or an operator's hand)
/// installed — `tls status`, `tls init` and `doctor` all say it this way.
pub const SOURCE_OPERATOR_SUPPLIED: &str = "operator-supplied";
/// The one word for material the local CA issued.
pub const SOURCE_LOCAL_CA: &str = "local-ca";

/// The local CA's lifetime. Long: clients pin it by reading the file the
/// same installation wrote, and a rotated CA is a client-visible event.
pub const CA_LIFETIME_DAYS: i64 = 3650;
/// The server leaf's lifetime. Short: it is re-issued automatically.
pub const LEAF_LIFETIME_DAYS: i64 = 90;
/// The leaf is re-issued when this many days (or fewer) remain.
pub const RENEWAL_WINDOW_DAYS: i64 = 30;
/// How often the running daemon re-checks the leaf (seconds).
pub const RENEWAL_CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;

pub(super) const CA_COMMON_NAME: &str = "ai-memory local CA";
pub(super) const LEAF_COMMON_NAME: &str = "ai-memory local server";
const ORGANIZATION: &str = "ai-memory";
/// Backdate `not_before` so a host whose clock lags the generator by a few
/// minutes still validates the fresh certificate.
pub(super) const NOT_BEFORE_SKEW_SECS: i64 = 5 * 60;
pub(super) const MODE_PRIVATE: u32 = 0o600;
pub(super) const MODE_PUBLIC: u32 = 0o644;
pub(super) const MODE_DIR: u32 = 0o700;

/// What `ensure_local_tls` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// CA and leaf generated (first boot).
    Generated,
    /// The leaf was re-issued from the existing CA (renewal window, or the
    /// bind host was not covered).
    Renewed { reason: String },
    /// Existing material is valid and covers the host.
    Reused,
    /// #3709 item 2 — `<key_dir>/tls/server.pem` was installed by the
    /// operator (`ai-memory tls import`): its issuer is not the local CA.
    /// Nothing is minted or renewed over it; an expired one REFUSES.
    OperatorSupplied,
}

/// The resolved local TLS material.
#[derive(Clone, Debug)]
pub struct LocalTls {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub ca_cert_path: PathBuf,
    pub outcome: Outcome,
    /// Days until the leaf expires, read from the certificate.
    pub leaf_days_remaining: i64,
}

/// Observed state of the leaf on disk (for doctor / status; read-only).
#[derive(Clone, Debug)]
pub struct LeafStatus {
    pub present: bool,
    /// #3709 F7 — `true` when `<key_dir>/tls/server.key` exists on disk. The
    /// verdict predicate must see the KEY as well as the certificate: a
    /// `present` cert without its key would fall through to the local
    /// bootstrap (mint-over) while the verdict falsely attests it is served.
    pub key_present: bool,
    pub days_remaining: Option<i64>,
    pub subject_alt_names: Vec<String>,
    pub within_renewal_window: bool,
    /// The issuer's common name, read from the certificate (#3709 item 2).
    pub issuer: String,
    /// `true` when the leaf was not issued by the local CA — installed by
    /// `ai-memory tls import`, or copied in by hand. The bootstrap never
    /// mints over it and the fleet-shape rule accepts it as enterprise PKI.
    pub operator_supplied: bool,
    /// `not_after` as RFC 3339, read from the certificate.
    pub not_after: Option<String>,
}

/// The local TLS directory under the resolved key directory.
///
/// # Errors
/// The key directory cannot be resolved or fails its posture check (#3198).
/// The one context line for a local-TLS artefact that could not be read.
pub(super) fn read_context(path: &Path) -> String {
    format!("reading {} (#3709)", path.display())
}

pub fn local_tls_dir() -> Result<PathBuf> {
    Ok(crate::identity::keypair::default_key_dir()?.join(TLS_SUBDIR))
}

pub(super) fn dn(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    dn.push(DnType::OrganizationName, ORGANIZATION);
    dn
}

pub(super) fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// The subject alternative names a leaf must carry: the loopback forms, the
/// machine hostname and the bind host (an IP literal or a DNS name).
#[must_use]
pub fn leaf_subject_alt_names(bind_host: &str) -> Vec<String> {
    let mut sans: Vec<String> = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Some(name) = gethostname::gethostname().to_str()
        && !name.is_empty()
    {
        sans.push(name.to_string());
    }
    let host = bind_host.trim().trim_matches(|c| c == '[' || c == ']');
    // A wildcard bind is reachable on every interface; the leaf cannot
    // enumerate them, so it covers the loopback + hostname set and the
    // operator supplies a proper certificate for a public endpoint.
    if !host.is_empty() && host != "0.0.0.0" && host != "::" {
        sans.push(host.to_string());
    }
    sans.sort();
    sans.dedup();
    sans
}

/// The `what` of TLS material in a not-durable report (#10214).
const TLS_MATERIAL_WHAT: &str = "TLS material";

pub(super) fn write_private(
    path: &Path,
    bytes: &[u8],
    report: &mut NotDurableReport,
) -> Result<()> {
    write_mode(path, bytes, MODE_PRIVATE, report)
}

pub(super) fn write_public(path: &Path, bytes: &[u8], report: &mut NotDurableReport) -> Result<()> {
    write_mode(path, bytes, MODE_PUBLIC, report)
}

/// Write one TLS file. An `Err` means NOT written. #10214: a file written but
/// not confirmed durable is noted in `report` and the caller's sequence goes
/// on (key, then certificate, then CA), so a set is never left half-written
/// by this; the caller reports every such file at its end. #10358: never
/// unlink `path` before `write_with_mode_durable` — the helper stages, fsyncs,
/// and atomically renames over `path`, so an existing private key is never
/// deleted on a mid-rewrite failure.
fn write_mode(path: &Path, bytes: &[u8], mode: u32, report: &mut NotDurableReport) -> Result<()> {
    report.note(
        crate::identity::keypair::write_with_mode_durable(path, bytes, mode, TLS_MATERIAL_WHAT)
            .with_context(|| format!("writing {} with mode {mode:o} (#3709)", path.display()))?,
    );
    Ok(())
}

pub(super) fn ensure_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating the local TLS directory {} (#3709)", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(MODE_DIR))
            .with_context(|| format!("chmod {MODE_DIR:o} {} (#3709)", dir.display()))?;
    }
    Ok(())
}

pub(super) fn rfc3339(when: time::OffsetDateTime) -> String {
    when.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| when.to_string())
}

pub(super) fn days_until(when: time::OffsetDateTime) -> i64 {
    (when - now()).whole_days()
}

/// Normalise a bind host the way [`leaf_subject_alt_names`] does.
pub(super) fn host_for_san(host: &str) -> String {
    host.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_string()
}
