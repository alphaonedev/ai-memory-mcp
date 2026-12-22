// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Certificate parsing, issuer signature verification, read-only leaf status,
//! and bundled-client CA loading (`#3709`).

use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context as _, Result};

use super::types::{
    LOCAL_CA_CERT_FILE, LeafStatus, OPERATOR_CA_CERT_FILE, RENEWAL_WINDOW_DAYS, SERVER_CERT_FILE,
    SERVER_KEY_FILE, TLS_SUBDIR, days_until, local_tls_dir, read_context, rfc3339,
};

/// What [`parse_leaf`] reads from one certificate, from the artefact itself.
#[derive(Clone, Debug)]
pub(super) struct ParsedCert {
    pub(super) not_after: time::OffsetDateTime,
    pub(super) sans: Vec<String>,
    pub(super) issuer_cn: String,
    pub(super) subject_cn: String,
    /// The certificate's DER, kept so [`issued_by`] can verify its
    /// signature against a CA we hold (F3: identity, never a CN string).
    pub(super) der: Vec<u8>,
}

/// F3 (#3709 review) — `true` when `leaf` was ISSUED BY `ca`: the issuer
/// name equals the CA's subject name AND the leaf's signature verifies
/// under the CA's public key (every verification algorithm the listener's
/// crypto provider supports is tried; a wrong algorithm simply fails). This
/// is how the bootstrap tells material it minted from material an operator
/// installed — by the CA it holds, never by a common-name string an
/// enterprise CA could also carry.
pub(super) fn issued_by(leaf_der: &[u8], ca_der: &[u8]) -> bool {
    let Ok((_, leaf)) = x509_parser::parse_x509_certificate(leaf_der) else {
        return false;
    };
    let Ok((_, ca)) = x509_parser::parse_x509_certificate(ca_der) else {
        return false;
    };
    if leaf.issuer().as_raw() != ca.subject().as_raw() {
        return false;
    }
    let ca_key: &[u8] = &ca.public_key().subject_public_key.data;
    let tbs: &[u8] = leaf.tbs_certificate.as_ref();
    let signature: &[u8] = &leaf.signature_value.data;
    rustls::crypto::ring::default_provider()
        .signature_verification_algorithms
        .all
        .iter()
        .any(|alg| alg.verify_signature(ca_key, tbs, signature).is_ok())
}

/// F4 (#3709 review) — SANs are foreign text from the artefact; render each
/// escaped (the way issuer / subject already are) so a `tls status` pasted
/// into a ticket cannot carry a control character through.
#[must_use]
pub fn render_sans(sans: &[String]) -> String {
    if sans.is_empty() {
        "none".to_string()
    } else {
        sans.iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn common_name(name: &x509_parser::x509::X509Name<'_>) -> String {
    name.iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map_or_else(|| name.to_string(), str::to_string)
}

/// Parse the FIRST PEM certificate's validity end, subject alternative
/// names and issuer / subject common names, from the artefact itself. A
/// fullchain file parses as its leaf (the leaf comes first).
pub(super) fn parse_leaf(pem_bytes: &[u8]) -> Result<ParsedCert> {
    let der = pem::parse(pem_bytes).context("parsing the certificate PEM (#3709)")?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.contents())
        .map_err(|e| anyhow::anyhow!("parsing the certificate DER: {e} (#3709)"))?;
    let not_after = cert.validity().not_after.to_datetime();
    let issuer_cn = common_name(cert.issuer());
    let subject_cn = common_name(cert.subject());
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                x509_parser::extensions::GeneralName::DNSName(d) => sans.push((*d).to_string()),
                x509_parser::extensions::GeneralName::IPAddress(bytes) => {
                    let ip = match bytes.len() {
                        4 => {
                            IpAddr::from(<[u8; 4]>::try_from(*bytes).unwrap_or([0; 4])).to_string()
                        }
                        16 => IpAddr::from(<[u8; 16]>::try_from(*bytes).unwrap_or([0; 16]))
                            .to_string(),
                        _ => continue,
                    };
                    sans.push(ip);
                }
                _ => {}
            }
        }
    }
    Ok(ParsedCert {
        not_after,
        sans,
        issuer_cn,
        subject_cn,
        der: der.contents().to_vec(),
    })
}

/// Read-only status of the leaf under `key_dir` (for doctor / `tls status`).
///
/// # Errors
/// The leaf exists but cannot be parsed (a corrupt artefact is reported,
/// never treated as absent).
pub fn leaf_status(key_dir: &Path) -> Result<LeafStatus> {
    let cert_path = key_dir.join(TLS_SUBDIR).join(SERVER_CERT_FILE);
    // #3709 F7 — the private key's presence is part of the material's state:
    // the verdict predicate refuses a broken pair rather than serving a cert
    // whose key is missing (which would mint a local certificate over it).
    let key_present = key_dir.join(TLS_SUBDIR).join(SERVER_KEY_FILE).exists();
    if !cert_path.exists() {
        return Ok(LeafStatus {
            present: false,
            key_present,
            days_remaining: None,
            subject_alt_names: Vec::new(),
            within_renewal_window: false,
            issuer: String::new(),
            operator_supplied: false,
            not_after: None,
        });
    }
    let pem_bytes = std::fs::read(&cert_path).with_context(|| read_context(&cert_path))?;
    let parsed = parse_leaf(&pem_bytes)?;
    let days = days_until(parsed.not_after);
    // F3 — minted by US only if it verifies under the local CA THIS key
    // directory holds; no local CA, no signature match, or an unreadable CA
    // file all mean "not ours" (operator-supplied). A common name proves
    // nothing: an enterprise CA may carry the same string.
    let ca_path = key_dir.join(TLS_SUBDIR).join(LOCAL_CA_CERT_FILE);
    let minted_locally = std::fs::read(&ca_path)
        .ok()
        .and_then(|ca_pem| parse_leaf(&ca_pem).ok())
        .is_some_and(|ca| issued_by(&parsed.der, &ca.der));
    Ok(LeafStatus {
        present: true,
        key_present,
        days_remaining: Some(days),
        subject_alt_names: parsed.sans,
        within_renewal_window: days <= RENEWAL_WINDOW_DAYS,
        operator_supplied: !minted_locally,
        issuer: parsed.issuer_cn,
        not_after: Some(rfc3339(parsed.not_after)),
    })
}

/// #3709 item 2 — `true` when `<key_dir>/tls/server.pem` exists and was
/// not issued by the local CA this key directory holds (the artefact
/// decides; no sidecar). A missing leaf is `false`; an unreadable one is
/// an error.
///
/// # Errors
/// The leaf exists but cannot be parsed.
pub fn operator_material_present(key_dir: &Path) -> Result<bool> {
    Ok(leaf_status(key_dir)?.operator_supplied)
}

/// The local CA certificate this installation wrote, as PEM — for the
/// BUNDLED clients only (`doctor --remote`, the MCP → daemon forward).
/// `Ok(None)` when no local CA exists (the operator supplied their own
/// material). Never used for federation peers: peer trust is explicit.
///
/// # Errors
/// The key directory cannot be resolved, or the CA file cannot be read.
pub fn local_ca_pem() -> Result<Option<Vec<u8>>> {
    let dir = local_tls_dir()?;
    // #3709 item 2 — an operator CA installed by `tls import --ca` is the
    // bundled clients' root when present; the local CA otherwise.
    let operator = dir.join(OPERATOR_CA_CERT_FILE);
    let path = if operator.exists() {
        operator
    } else {
        dir.join(LOCAL_CA_CERT_FILE)
    };
    if !path.exists() {
        return Ok(None);
    }
    std::fs::read(&path)
        .map(Some)
        .with_context(|| format!("reading the local CA {} (#3709)", path.display()))
}

/// [`local_ca_pem`] as a `reqwest` root certificate for the bundled clients.
///
/// # Errors
/// See [`local_ca_pem`]; a CA file that does not parse is an error, never
/// silently ignored.
pub fn local_ca_certificate() -> Result<Option<reqwest::Certificate>> {
    match local_ca_pem()? {
        None => Ok(None),
        Some(pem_bytes) => reqwest::Certificate::from_pem(&pem_bytes)
            .map(Some)
            .context("parsing the local CA certificate (#3709)"),
    }
}
