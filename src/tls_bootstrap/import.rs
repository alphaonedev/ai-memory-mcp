// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Verification and installation of operator-supplied TLS certificates and
//! private keys (`#3709` item 2).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

use super::cert::{issued_by, parse_leaf, render_sans};
use super::types::{
    NotDurableReport, OPERATOR_CA_CERT_FILE, SERVER_CERT_FILE, SERVER_KEY_FILE, TLS_SUBDIR,
    days_until, ensure_dir, host_for_san, read_context, rfc3339, write_private, write_public,
};

/// #3709 item 2 — what `ai-memory tls import` verified and installed.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ImportReport {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// Set when `--ca` was given: the bundle the bundled clients now trust.
    pub ca_cert_path: Option<PathBuf>,
    pub issuer: String,
    pub subject: String,
    pub subject_alt_names: Vec<String>,
    pub not_after: String,
    pub days_remaining: i64,
    /// Certificates in the supplied file (a fullchain carries more than one).
    pub chain_len: usize,
    /// The host whose SAN coverage was verified, when `--host` was given.
    pub host_checked: Option<String>,
}

/// #3709 item 2 — verify an operator's certificate + key pair and install
/// it under `<key_dir>/tls/` as the listener's material. Every check runs
/// BEFORE anything is written, so a refused import leaves the directory
/// exactly as it was: the PEM pair parses the way the listener parses it,
/// the private key matches the leaf (`SubjectPublicKeyInfo` comparison, the
/// listener's own loader), the leaf is not expired, `host` (when given) is
/// covered by a subject alternative name, and `ca_pem` (when given) is the
/// leaf's issuer by name. A fullchain file is accepted (leaf first).
///
/// # Errors
/// Any check above fails — the message names the property, never the key
/// bytes — or the directory cannot be written.
pub fn import_operator_material(
    key_dir: &Path,
    cert_pem: &[u8],
    key_pem: &[u8],
    ca_pem: Option<&[u8]>,
    host: Option<&str>,
) -> Result<ImportReport> {
    let tag = crate::transit_encryption::ISSUE_TAG;
    let chain = crate::tls::rustls_pki_pem_iter_certs(cert_pem)
        .with_context(|| format!("{tag}: --cert is not a PEM certificate (nothing installed)"))?;
    let key = crate::tls::rustls_pki_pem_parse_private_key(key_pem)
        .with_context(|| format!("{tag}: --key is not a PEM private key (nothing installed)"))?;
    let chain_len = chain.len();
    // The explicit ring provider: this verb runs before any process-default
    // provider is installed (the listener installs one at bind time).
    rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(crate::tls::SUPPORTED_PROTOCOL_VERSIONS)
    .map_err(|e| anyhow::anyhow!("{tag}: building the listener configuration: {e}"))?
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .map_err(|e| {
        anyhow::anyhow!(
            "{tag}: the private key does not match the certificate, or the listener cannot \
                 load the pair ({e}); nothing installed"
        )
    })?;
    let leaf = parse_leaf(cert_pem)?;
    let days = days_until(leaf.not_after);
    if days < 0 {
        anyhow::bail!(
            "{tag}: the certificate EXPIRED {} day(s) ago ({}); nothing installed. Fix: {}",
            -days,
            rfc3339(leaf.not_after),
            crate::transit_encryption::REMEDY_TLS_RENEW
        );
    }
    let host_checked = match host {
        Some(h) => {
            let want = host_for_san(h);
            if !leaf.sans.iter().any(|s| s.eq_ignore_ascii_case(&want)) {
                anyhow::bail!(
                    "{tag}: the certificate does not cover host {want:?} (subject alternative \
                     names: {}); nothing installed",
                    render_sans(&leaf.sans)
                );
            }
            Some(want)
        }
        None => None,
    };
    let dir = key_dir.join(TLS_SUBDIR);
    let operator_ca_path = dir.join(OPERATOR_CA_CERT_FILE);
    match ca_pem {
        Some(ca) => {
            crate::tls::rustls_pki_pem_iter_certs(ca).with_context(|| {
                format!("{tag}: --ca is not a PEM certificate (nothing installed)")
            })?;
            let ca_cert = parse_leaf(ca)?;
            // F3 — the bundle must have ISSUED the leaf (name + signature),
            // not merely carry the issuer's name.
            if !issued_by(&leaf.der, &ca_cert.der) {
                anyhow::bail!(
                    "{tag}: --ca (subject {:?}) did not issue this certificate (issuer {:?}): \
                     the name or the signature does not verify; nothing installed",
                    ca_cert.subject_cn,
                    leaf.issuer_cn
                );
            }
        }
        None => {
            // F5 (#3709 review) — a bundle retained from an earlier import
            // is the bundled clients' trust root; installing a leaf it did
            // not issue would leave them verifying against the wrong root
            // and failing without naming the cause. Refuse, naming the fix.
            if operator_ca_path.exists() {
                let retained = std::fs::read(&operator_ca_path)
                    .with_context(|| read_context(&operator_ca_path))?;
                let retained_ca = parse_leaf(&retained)?;
                if !issued_by(&leaf.der, &retained_ca.der) {
                    anyhow::bail!(
                        "{tag}: the retained CA bundle {} (subject {:?}) did not issue this \
                         certificate (issuer {:?}), so the bundled clients would trust the wrong \
                         root; pass --ca <the issuing bundle> or remove that file first; nothing \
                         installed",
                        operator_ca_path.display(),
                        retained_ca.subject_cn,
                        leaf.issuer_cn
                    );
                }
            }
        }
    }

    ensure_dir(&dir)?;
    let cert_path = dir.join(SERVER_CERT_FILE);
    let key_path = dir.join(SERVER_KEY_FILE);
    let mut report = NotDurableReport::new();
    write_private(&key_path, key_pem, &mut report)?;
    write_public(&cert_path, cert_pem, &mut report)?;
    let ca_cert_path = match ca_pem {
        Some(ca) => {
            write_public(&operator_ca_path, ca, &mut report)?;
            Some(operator_ca_path)
        }
        // A retained bundle that verified the new leaf stays the trust root.
        None => operator_ca_path.exists().then_some(operator_ca_path),
    };
    report.finish()?;
    Ok(ImportReport {
        cert_path,
        key_path,
        ca_cert_path,
        issuer: leaf.issuer_cn,
        subject: leaf.subject_cn,
        subject_alt_names: leaf.sans,
        not_after: rfc3339(leaf.not_after),
        days_remaining: days,
        chain_len,
        host_checked,
    })
}
