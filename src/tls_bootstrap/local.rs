// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Local CA generation, leaf certificate issuance, and bootstrap orchestration
//! (`#3709`, `#10214`, `#10292`, `#10310`).

use std::path::Path;

use anyhow::{Context as _, Result};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};

use super::cert::{leaf_status, parse_leaf};
use super::types::{
    CA_COMMON_NAME, CA_LIFETIME_DAYS, LEAF_COMMON_NAME, LEAF_LIFETIME_DAYS, LOCAL_CA_CERT_FILE,
    LOCAL_CA_KEY_FILE, LocalTls, NOT_BEFORE_SKEW_SECS, NotDurableReport, OPERATOR_CA_CERT_FILE,
    Outcome, RENEWAL_WINDOW_DAYS, SERVER_CERT_FILE, SERVER_KEY_FILE, TLS_SUBDIR, days_until, dn,
    ensure_dir, leaf_subject_alt_names, now, read_context, write_private, write_public,
};

fn generate_ca(dir: &Path, report: &mut NotDurableReport) -> Result<(String, KeyPair)> {
    let mut params = CertificateParams::new(Vec::<String>::new())
        .context("building the local CA parameters (#3709)")?;
    params.distinguished_name = dn(CA_COMMON_NAME);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = now() - time::Duration::seconds(NOT_BEFORE_SKEW_SECS);
    params.not_after = now() + time::Duration::days(CA_LIFETIME_DAYS);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .context("generating the local CA key (#3709)")?;
    let cert = params
        .self_signed(&key)
        .context("self-signing the local CA (#3709)")?;
    let ca_pem = cert.pem();
    write_private(
        &dir.join(LOCAL_CA_KEY_FILE),
        key.serialize_pem().as_bytes(),
        report,
    )?;
    write_public(&dir.join(LOCAL_CA_CERT_FILE), ca_pem.as_bytes(), report)?;
    Ok((ca_pem, key))
}

fn issue_leaf(
    dir: &Path,
    ca_pem: &str,
    ca_key: KeyPair,
    sans: &[String],
    report: &mut NotDurableReport,
) -> Result<()> {
    let issuer = Issuer::from_ca_cert_pem(ca_pem, ca_key)
        .context("re-reading the local CA as an issuer (#3709)")?;
    let mut params = CertificateParams::new(sans.to_vec())
        .context("building the server certificate parameters (#3709)")?;
    params.distinguished_name = dn(LEAF_COMMON_NAME);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = now() - time::Duration::seconds(NOT_BEFORE_SKEW_SECS);
    params.not_after = now() + time::Duration::days(LEAF_LIFETIME_DAYS);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .context("generating the server key (#3709)")?;
    let cert = params
        .signed_by(&key, &issuer)
        .context("signing the server certificate with the local CA (#3709)")?;
    write_private(
        &dir.join(SERVER_KEY_FILE),
        key.serialize_pem().as_bytes(),
        report,
    )?;
    write_public(&dir.join(SERVER_CERT_FILE), cert.pem().as_bytes(), report)?;
    Ok(())
}

fn load_ca(dir: &Path) -> Result<Option<(String, KeyPair)>> {
    let cert_path = dir.join(LOCAL_CA_CERT_FILE);
    let key_path = dir.join(LOCAL_CA_KEY_FILE);
    if !cert_path.exists() || !key_path.exists() {
        return Ok(None);
    }
    let ca_pem = std::fs::read_to_string(&cert_path).with_context(|| read_context(&cert_path))?;
    let key_pem = std::fs::read_to_string(&key_path).with_context(|| read_context(&key_path))?;
    let key = KeyPair::from_pem(&key_pem)
        .with_context(|| format!("parsing the local CA key {} (#3709)", key_path.display()))?;
    // The CA must itself be inside its validity; an expired CA is
    // regenerated (clients re-read the CA file the same installation wrote).
    let ca = parse_leaf(ca_pem.as_bytes())?;
    if days_until(ca.not_after) <= RENEWAL_WINDOW_DAYS {
        return Ok(None);
    }
    Ok(Some((ca_pem, key)))
}

/// Ensure valid local TLS material exists for a listener on `bind_host`,
/// generating or renewing as needed. Every failure is an error — never a
/// plaintext fallback (#3705 / #3709).
///
/// # Errors
/// The key directory is unusable, or generation / renewal / parsing fails,
/// or (#10214) a file is written but not confirmed durable (the typed
/// [`NotDurableReport`]).
pub fn ensure_local_tls(key_dir: &Path, bind_host: &str) -> Result<LocalTls> {
    let (local, report) = ensure_local_tls_reported(key_dir, bind_host)?;
    report.finish()?;
    Ok(local)
}

/// #10292 — [`ensure_local_tls`] with the durability reported beside the
/// material, never in place of it: a CA or leaf written but not confirmed
/// durable is complete on disk, and a caller that serves it acts on the
/// [`LocalTls`] and reports the durability on its own.
///
/// # Errors
/// The key directory is unusable, or generation / renewal / parsing fails.
pub(crate) fn ensure_local_tls_reported(
    key_dir: &Path,
    bind_host: &str,
) -> Result<(LocalTls, NotDurableReport)> {
    let dir = key_dir.join(TLS_SUBDIR);
    ensure_dir(&dir)?;
    let cert_path = dir.join(SERVER_CERT_FILE);
    let key_path = dir.join(SERVER_KEY_FILE);
    let ca_cert_path = dir.join(LOCAL_CA_CERT_FILE);
    let wanted = leaf_subject_alt_names(bind_host);

    // #3709 item 2 — operator-supplied material (`tls import`) is never
    // minted over, renewed or shadowed: it IS the certificate. Expired
    // operator material is a refusal naming its fix, never a re-issue and
    // never plaintext.
    if cert_path.exists() && key_path.exists() {
        let status = leaf_status(key_dir)?;
        if status.operator_supplied {
            let days = status.days_remaining.unwrap_or_default();
            if days < 0 {
                anyhow::bail!(
                    "{}: the operator-supplied certificate {} (issuer {:?}) EXPIRED {} day(s) \
                     ago — refusing to serve it. Fix: {}",
                    crate::transit_encryption::ISSUE_TAG,
                    cert_path.display(),
                    status.issuer,
                    -days,
                    crate::transit_encryption::REMEDY_TLS_RENEW
                );
            }
            return Ok((
                LocalTls {
                    cert_path,
                    key_path,
                    ca_cert_path: dir.join(OPERATOR_CA_CERT_FILE),
                    outcome: Outcome::OperatorSupplied,
                    leaf_days_remaining: days,
                },
                NotDurableReport::new(),
            ));
        }
    }

    // #10214: every file of the CA and leaf is written before a file not
    // confirmed durable is reported. #10310: an error after a file was
    // noted keeps the report as its context.
    let mut report = NotDurableReport::new();
    match mint_or_reuse(key_dir, &dir, &wanted, &mut report) {
        Ok((outcome, leaf_days_remaining)) => Ok((
            LocalTls {
                cert_path,
                key_path,
                ca_cert_path,
                outcome,
                leaf_days_remaining,
            },
            report,
        )),
        Err(e) => Err(report.context_on(e)),
    }
}

/// The CA and leaf steps of [`ensure_local_tls_reported`]: every file
/// written is noted in `report`, which the caller keeps on an `Err` (#10310).
fn mint_or_reuse(
    key_dir: &Path,
    dir: &Path,
    wanted: &[String],
    report: &mut NotDurableReport,
) -> Result<(Outcome, i64)> {
    let cert_path = dir.join(SERVER_CERT_FILE);
    let key_path = dir.join(SERVER_KEY_FILE);
    let (ca_pem, ca_key, fresh_ca) = match load_ca(dir)? {
        Some((pem, key)) => (pem, key, false),
        None => {
            let (pem, key) = generate_ca(dir, report)?;
            (pem, key, true)
        }
    };

    let renew_reason: Option<String> = if fresh_ca {
        Some("first boot (no local CA)".to_string())
    } else if !cert_path.exists() || !key_path.exists() {
        Some("no server certificate".to_string())
    } else {
        let status = leaf_status(key_dir)?;
        let missing: Vec<&String> = wanted
            .iter()
            .filter(|w| !status.subject_alt_names.contains(w))
            .collect();
        if status.within_renewal_window {
            Some(format!(
                "{} day(s) to expiry (renewal window {RENEWAL_WINDOW_DAYS})",
                status.days_remaining.unwrap_or_default()
            ))
        } else if !missing.is_empty() {
            Some(format!(
                "certificate does not cover {}",
                missing
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        } else {
            None
        }
    };

    let outcome = match renew_reason {
        Some(reason) => {
            issue_leaf(dir, &ca_pem, ca_key, wanted, report)?;
            if fresh_ca {
                Outcome::Generated
            } else {
                Outcome::Renewed { reason }
            }
        }
        None => Outcome::Reused,
    };
    let status = leaf_status(key_dir)?;
    Ok((outcome, status.days_remaining.unwrap_or_default()))
}
