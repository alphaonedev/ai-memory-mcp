// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;

use super::envelopes::EdgeEnvelope;
use super::signing::{canonical_signed_bytes, hex_sha256, hex_to_bytes};
use super::ustar::read_ustar;
use super::{MANIFEST_FILE_NAME, Manifest, ManifestFile, SignatureStatus, VerificationReport};
use crate::identity::sign::SignableLink;

/// Verify a forensic bundle on disk.
///
/// Re-reads the tarball, recomputes every file's SHA-256, cross-
/// checks the manifest's signature (when present), and re-verifies
/// every edge envelope's Ed25519 signature.
///
/// # Errors
///
/// Propagates I/O errors reading the tarball or parse errors for the
/// embedded manifest. A successful return with `ok = false` means the
/// bundle was structurally valid but failed integrity checks; an
/// `Err` means we couldn't even unpack the archive.
pub fn verify(bundle_path: &Path) -> Result<VerificationReport> {
    let bytes = fs::read(bundle_path)
        .with_context(|| format!("read bundle from {}", bundle_path.display()))?;
    let files = read_ustar(&bytes).context("parse forensic bundle tar")?;

    let manifest_bytes = files
        .get(MANIFEST_FILE_NAME)
        .ok_or_else(|| anyhow!("bundle is missing manifest.json"))?
        .clone();
    let manifest: Manifest =
        serde_json::from_slice(&manifest_bytes).context("parse manifest.json")?;

    let mut report = VerificationReport {
        ok: true,
        bundle_path: bundle_path.display().to_string(),
        manifest_present: true,
        schema_version: manifest.schema_version,
        memory_id: manifest.memory_id.clone(),
        signer_agent_id: manifest.signer_agent_id.clone(),
        signature_status: SignatureStatus::Absent,
        tampered_files: Vec::new(),
        missing_files: Vec::new(),
        extra_files: Vec::new(),
        chain_edges_failed: Vec::new(),
    };

    // 1) Compare per-file SHA-256s + presence.
    let manifest_index: BTreeMap<&str, &ManifestFile> = manifest
        .files
        .iter()
        .map(|m| (m.path.as_str(), m))
        .collect();
    for (path, body) in &files {
        if path == MANIFEST_FILE_NAME {
            continue;
        }
        match manifest_index.get(path.as_str()) {
            Some(mf) => {
                let actual = hex_sha256(body);
                if actual != mf.sha256 || u64::try_from(body.len()).unwrap_or(0) != mf.size {
                    report.tampered_files.push(path.clone());
                }
            }
            None => report.extra_files.push(path.clone()),
        }
    }
    for (path, _) in manifest_index.iter() {
        if !files.contains_key(*path) {
            report.missing_files.push((*path).to_string());
        }
    }

    // 2) Manifest signature (NHI-P0-3: history-aware key lookup + verify_strict).
    if let (Some(signer), Some(sig_b64)) = (
        manifest.signer_agent_id.as_ref(),
        manifest.signature.as_ref(),
    ) {
        let at_ts = crate::identity::verify::parse_rfc3339_unix_secs(&manifest.generated_at);
        let keys = crate::identity::verify::lookup_verifying_keys_at(signer, at_ts);
        if keys.is_empty() {
            report.signature_status = SignatureStatus::UnknownSigner;
        } else {
            let signed_bytes = canonical_signed_bytes(&Manifest {
                signer_agent_id: None,
                signature: None,
                ..manifest.clone()
            });
            let sig_bytes = STANDARD_NO_PAD
                .decode(sig_b64)
                .context("decode manifest signature")?;
            if sig_bytes.len() != ed25519_dalek::SIGNATURE_LENGTH {
                anyhow::bail!("manifest signature has wrong length");
            }
            report.signature_status = match crate::identity::verify::verify_strict_with_any_key(
                &keys,
                &signed_bytes,
                &sig_bytes,
            ) {
                Some(_) => SignatureStatus::Verified,
                None => SignatureStatus::Failed,
            };
        }
    }

    // 3) Re-verify every edge envelope's signature.
    for (path, body) in &files {
        if !path.starts_with("edges/") || !path.ends_with(".json") {
            continue;
        }
        let edge: EdgeEnvelope = match serde_json::from_slice(body) {
            Ok(e) => e,
            Err(_) => {
                report.chain_edges_failed.push(path.clone());
                continue;
            }
        };
        if !verify_edge_envelope(&edge) {
            report.chain_edges_failed.push(path.clone());
        }
    }

    // 4) Roll the per-section failures into the top-level ok flag.
    //
    // #1907 — a file present in the tar but ABSENT from the (signed) manifest
    // is an injected file: `canonical_signed_bytes` enumerates the exact
    // manifest file set, so a signed bundle must reject any unlisted entry
    // (an injected `edges/*.json` with `signature_hex=null` even passes
    // `verify_edge_envelope`, so it never lands in `chain_edges_failed`).
    // Treat any extra file as a hard integrity failure regardless of type.
    report.ok = report.tampered_files.is_empty()
        && report.missing_files.is_empty()
        && report.extra_files.is_empty()
        && report.chain_edges_failed.is_empty()
        && !matches!(report.signature_status, SignatureStatus::Failed);

    Ok(report)
}

/// Re-derive the canonical CBOR bytes from an [`EdgeEnvelope`] and
/// verify the embedded Ed25519 signature. Returns `true` for unsigned
/// edges (no signature to falsify) and signed edges that verify
/// cleanly. Returns `false` only when a present signature fails to
/// verify against the bundled `observed_by` public key.
pub(super) fn verify_edge_envelope(edge: &EdgeEnvelope) -> bool {
    let Some(sig_hex) = edge.signature_hex.as_ref() else {
        return true; // unsigned — nothing to verify
    };
    let Some(observed_by) = edge.observed_by.as_ref() else {
        return false; // signed but no agent_id — broken envelope
    };
    let at_ts = crate::identity::verify::parse_rfc3339_unix_secs(&edge.created_at);
    let keys = crate::identity::verify::lookup_verifying_keys_at(observed_by, at_ts);
    if keys.is_empty() {
        // Signer key not enrolled locally — auditor can't decide, but
        // we treat this as a verification failure on the conservative
        // side (the auditor running `verify-forensic-bundle` is
        // expected to have the chain's signers in their key dir).
        return false;
    }
    let Ok(sig_bytes) = hex_to_bytes(sig_hex) else {
        return false;
    };
    let link_v2 = crate::identity::sign::SignableLinkV2 {
        v1: SignableLink {
            src_id: &edge.source_id,
            dst_id: &edge.target_id,
            relation: &edge.relation,
            observed_by: Some(observed_by),
            created_at: Some(edge.created_at.as_str()),
            valid_from: edge.valid_from.as_deref(),
            valid_until: edge.valid_until.as_deref(),
        },
        source_cid: edge.source_cid.as_deref(),
        target_cid: edge.target_cid.as_deref(),
    };
    crate::identity::verify::verify_link_v2_with_any_key(&keys, &link_v2, &sig_bytes).is_ok()
}

// ─────────────────────────────────────────────────────────────────────
// CLI entry points (called by daemon_runtime dispatch)
// ─────────────────────────────────────────────────────────────────────
