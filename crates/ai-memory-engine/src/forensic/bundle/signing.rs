// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use ed25519_dalek::Signer;
use sha2::{Digest, Sha256};

use super::Manifest;
use crate::identity::keypair as kp_mod;

/// Canonical signing input: `path:size:sha256` per file, joined by
/// `\n`, then the bundle's schema version + memory id appended. The
/// ordering of the `manifest.files` vec is already deterministic (it
/// reflects `BundleFiles`'s BTreeMap iteration order), so the same
/// bundle always produces the same signing input.
pub fn canonical_signed_bytes(m: &Manifest) -> Vec<u8> {
    let mut out = String::new();
    for f in &m.files {
        out.push_str(&f.path);
        out.push(':');
        out.push_str(&f.size.to_string());
        out.push(':');
        out.push_str(&f.sha256);
        out.push('\n');
    }
    out.push_str("schema_version:");
    out.push_str(&m.schema_version.to_string());
    out.push('\n');
    out.push_str("memory_id:");
    out.push_str(&m.memory_id);
    out.push('\n');
    out.into_bytes()
}

/// Sign the manifest's canonical bytes with the daemon key of the default
/// key directory under the active security posture (see
/// [`sign_manifest_with`]). Returns `(agent_id, base64_signature)`, or
/// `Ok(None)` with a WARN for the "unsigned bundle" mode, which still
/// verifies for integrity (every file's SHA-256 is recomputed and compared)
/// but lacks attestation. Under `asi-hard` the unsigned mode is a refusal.
pub(super) fn sign_manifest_if_keyed(manifest: &Manifest) -> Result<Option<(String, String)>> {
    sign_manifest_with(
        manifest,
        kp_mod::default_key_dir(),
        crate::security_profile::is_asi_hard(),
    )
}

/// #9185 M-B: the prefix of every unsigned-bundle WARN.
pub(super) const UNSIGNED_BUNDLE_WARN: &str = "forensic: the bundle is UNSIGNED";

/// #9185 M-B: the operator action every unsigned-bundle WARN names.
pub(super) const PROVISION_DAEMON_KEY_ACTION: &str =
    "provision the daemon key with `ai-memory identity generate --agent-id daemon`";

/// #9185 M-B (Y-2, Y-5): WARN that the bundle is unsigned, with the reason
/// and the operator action, and return the unsigned outcome.
pub(super) fn unsigned_bundle(reason: &str) -> Option<(String, String)> {
    tracing::warn!("{UNSIGNED_BUNDLE_WARN}: {reason}; {PROVISION_DAEMON_KEY_ACTION}");
    None
}

/// #8863 / #9185 M-B — [`sign_manifest_if_keyed`] with the key directory and
/// the posture passed in, so every arm is testable without the environment.
///
/// Only the daemon identity ([`kp_mod::DAEMON_KEYPAIR_LABEL`]) ever signs a
/// forensic manifest; other agents' keys in the directory are never looked
/// at (before #8863 the first key in sort order signed). The key is resolved
/// through the curator's own helper,
/// [`kp_mod::ensure_and_load_label_keypair_in`], so export and curator mint
/// and load the one daemon key the same way (Y-1, the helper's atomic claim
/// is Y-4):
///
/// - default posture: a missing daemon key is minted (WARN with key id and
///   path, Y-2); every arm that cannot sign returns the unsigned bundle with
///   a WARN naming the reason and the operator action (Y-5);
/// - `asi-hard`: an unusable key directory or an unprovisioned daemon key is
///   refused BEFORE any mint attempt, so no key file is written (Y-3), and
///   every other unsigned arm is refused by the helper.
///
/// # Errors
///
/// Only the `asi-hard` refusals above, with the exact
/// [`kp_mod::no_signing_identity_refusal`] / [`kp_mod::public_only_refusal`]
/// text.
pub(super) fn sign_manifest_with(
    manifest: &Manifest,
    key_dir: Result<PathBuf>,
    asi_hard: bool,
) -> Result<Option<(String, String)>> {
    let label = kp_mod::DAEMON_KEYPAIR_LABEL;
    let dir = match key_dir {
        Ok(dir) => dir,
        Err(e) => {
            let cause = format!("no usable key directory ({e:#})");
            if let Some(refusal) = kp_mod::no_signing_identity_refusal(asi_hard, &cause) {
                anyhow::bail!(refusal);
            }
            return Ok(unsigned_bundle(&cause));
        }
    };
    if asi_hard {
        let provisioned = kp_mod::agent_pub_path(&dir, label).exists()
            || kp_mod::agent_priv_path(&dir, label).exists();
        if !provisioned {
            let cause = format!("no daemon signing key is provisioned in {}", dir.display());
            if let Some(refusal) = kp_mod::no_signing_identity_refusal(true, &cause) {
                anyhow::bail!(refusal);
            }
        }
    }
    let (kp, outcome) = kp_mod::ensure_and_load_label_keypair_in(Ok(dir.clone()), label, asi_hard)?;
    let Some(kp) = kp else {
        let reason = match outcome {
            Some(kp_mod::EnsureOutcome::PublicOnlyDegraded { .. }) => format!(
                "only the public {label} key is on disk in {}",
                dir.display()
            ),
            Some(kp_mod::EnsureOutcome::SkippedDisabled) => {
                format!("{label} key generation is disabled")
            }
            Some(_) => format!("the {label} private key in {} is unreadable", dir.display()),
            None => format!(
                "the {label} key in {} could not be minted or loaded",
                dir.display()
            ),
        };
        if let Some(refusal) = kp_mod::no_signing_identity_refusal(asi_hard, &reason) {
            anyhow::bail!(refusal);
        }
        return Ok(unsigned_bundle(&reason));
    };
    if let Some(kp_mod::EnsureOutcome::Generated { pub_path }) = &outcome {
        tracing::warn!(
            "forensic: minted the daemon signing key {label}:{} at {} on first use; \
             back it up, it is now the bundle attestation identity",
            kp.public_base64(),
            pub_path.display()
        );
    }
    let Some(signing) = kp.private.as_ref() else {
        let reason = format!(
            "only the public {label} key is on disk in {}",
            dir.display()
        );
        if let Some(refusal) = kp_mod::no_signing_identity_refusal(asi_hard, &reason) {
            anyhow::bail!(refusal);
        }
        return Ok(unsigned_bundle(&reason));
    };
    let sig = signing.sign(&canonical_signed_bytes(manifest));
    Ok(Some((
        label.to_string(),
        STANDARD_NO_PAD.encode(sig.to_bytes()),
    )))
}

// ─────────────────────────────────────────────────────────────────────
// Substrate readers
// ─────────────────────────────────────────────────────────────────────

pub(super) fn bytes_to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(super) fn hex_to_bytes(s: &str) -> Result<Vec<u8>> {
    // #1891 — reject non-ASCII / non-hex up front so we never index a `&str`
    // by byte range across a multi-byte UTF-8 char boundary (which panics).
    // `signature_hex` is attacker-controlled (edges/*.json inside an untrusted
    // bundle), so this must fail closed, not abort the verifier.
    if !s.is_ascii() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("hex string contains non-hex characters");
    }
    if !s.len().is_multiple_of(2) {
        bail!("hex string has odd length");
    }
    // Operate on bytes in chunks of 2 — slicing can never cross a char
    // boundary because every byte is guaranteed ASCII above.
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).expect("ascii hex digits");
        let byte =
            u8::from_str_radix(pair, 16).with_context(|| format!("invalid hex pair '{pair}'"))?;
        out.push(byte);
    }
    Ok(out)
}

pub(super) fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    bytes_to_hex(&hasher.finalize())
}

// ─────────────────────────────────────────────────────────────────────
// Minimal deterministic POSIX ustar writer + reader
// ─────────────────────────────────────────────────────────────────────
//
// We could pull in the `tar` crate, but that adds a transitive dep (it
// is not currently in the lockfile). The bundle format we need is a
// tiny subset of ustar — every file is a regular file, every name
// fits in 100 bytes, no symlinks, no hardlinks, no PAX extensions. A
// 80-line writer + reader keeps the dep surface flat per repo
// convention and makes the format trivially auditable.
//
// All header fields are pinned to constants so two builds over the
// same `BundleFiles` produce byte-identical archives:
//
//   - uid / gid: 0
//   - mode: 0o644
//   - mtime: 0 (Unix epoch)
//   - uname / gname: empty
//
// The only operator-visible field is the file name (BTreeMap key);
// the rest of the header derives from the file body.
