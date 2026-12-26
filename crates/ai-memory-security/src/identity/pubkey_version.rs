// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L1 selectors over [`crate::models::pubkey_history::AgentPubkeyVersion`].

use anyhow::Context as _;

use crate::models::pubkey_history::AgentPubkeyVersion;

/// Result of selecting timestamp-eligible attestation keys while separating
/// revoked keys so write/ingest paths can refuse or quarantine signatures
/// minted by revoked keys (NHI-P0-2, #10830).
#[derive(Debug, Clone)]
pub struct SelectedAttestationKeys<'a> {
    /// Non-revoked keys whose validity window covers the signed timestamp.
    pub active_candidates: Vec<&'a AgentPubkeyVersion>,
    /// Revoked keys for this identity (never eligible to mint new
    /// `agent_attested` writes even for backdated timestamps).
    pub revoked_keys: Vec<&'a AgentPubkeyVersion>,
}

/// Select one strict-window non-revoked row after validating dense,
/// chronological, non-overlapping history.
///
/// # Errors
///
/// Fails closed on malformed timestamps, non-monotonic history, or ambiguity.
pub fn select_agent_pubkey_version_at<'a>(
    versions: &'a [AgentPubkeyVersion],
    at_rfc3339: &str,
) -> anyhow::Result<Option<&'a AgentPubkeyVersion>> {
    let selected = select_agent_pubkey_versions_at_with_skew(versions, at_rfc3339, 0)?;
    if selected.active_candidates.len() > 1 {
        anyhow::bail!("ambiguous pubkey history: multiple keys cover the signed timestamp");
    }
    Ok(selected.active_candidates.into_iter().next())
}

/// Select skew-eligible non-revoked re-verification candidates from a strict
/// ledger. Revoked versions (`revoked_at.is_some()`) are excluded.
///
/// # Errors
///
/// Fails closed on malformed timestamps or invalid history windows.
pub fn select_agent_pubkey_versions_for_attestation<'a>(
    versions: &'a [AgentPubkeyVersion],
    at_rfc3339: &str,
) -> anyhow::Result<Vec<&'a AgentPubkeyVersion>> {
    Ok(select_agent_pubkey_versions_with_revocations(versions, at_rfc3339)?.active_candidates)
}

/// NHI-P0-2 (#10830) — select skew-eligible non-revoked attestation candidates
/// AND collect all revoked versions on this identity's ledger so write/ingest
/// paths can refuse backdated `agent_attested` minting with revoked keys.
///
/// # Errors
///
/// Fails closed on malformed timestamps or invalid history windows.
pub fn select_agent_pubkey_versions_with_revocations<'a>(
    versions: &'a [AgentPubkeyVersion],
    at_rfc3339: &str,
) -> anyhow::Result<SelectedAttestationKeys<'a>> {
    select_agent_pubkey_versions_at_with_skew(
        versions,
        at_rfc3339,
        crate::identity::attest::ATTEST_CREATED_AT_SKEW_SECS,
    )
}

fn select_agent_pubkey_versions_at_with_skew<'a>(
    versions: &'a [AgentPubkeyVersion],
    at_rfc3339: &str,
    skew_secs: i64,
) -> anyhow::Result<SelectedAttestationKeys<'a>> {
    let at = chrono::DateTime::parse_from_rfc3339(at_rfc3339)
        .with_context(|| "parsing signed envelope timestamp for pubkey-history lookup")?;
    let skew = chrono::Duration::seconds(skew_secs);
    let mut previous_bound: Option<chrono::DateTime<chrono::FixedOffset>> = None;
    let mut previous_end: Option<Option<chrono::DateTime<chrono::FixedOffset>>> = None;
    let mut active_candidates = Vec::new();
    let mut revoked_keys = Vec::new();

    for (index, row) in versions.iter().enumerate() {
        if crate::identity::keypair::canonical_public_base64(&row.pubkey_b64)? != row.pubkey_b64 {
            anyhow::bail!("noncanonical agent pubkey history for {}", row.agent_id);
        }
        let expected_version = i64::try_from(index + 1)
            .context("pubkey history contains more versions than i64 can represent")?;
        if row.version != expected_version {
            anyhow::bail!(
                "pubkey history has a missing or out-of-order version for {}",
                row.agent_id
            );
        }
        let bound = chrono::DateTime::parse_from_rfc3339(&row.bound_at)
            .with_context(|| format!("parsing pubkey history bound_at for {}", row.agent_id))?;
        let end = row
            .superseded_at
            .as_deref()
            .map(chrono::DateTime::parse_from_rfc3339)
            .transpose()
            .with_context(|| {
                format!("parsing pubkey history superseded_at for {}", row.agent_id)
            })?;
        if let Some(revoked) = row.revoked_at.as_deref() {
            chrono::DateTime::parse_from_rfc3339(revoked).with_context(|| {
                format!("parsing pubkey history revoked_at for {}", row.agent_id)
            })?;
        }
        if let Some(compromised) = row.compromised_from.as_deref() {
            chrono::DateTime::parse_from_rfc3339(compromised).with_context(|| {
                format!(
                    "parsing pubkey history compromised_from for {}",
                    row.agent_id
                )
            })?;
        }
        if end.as_ref().is_some_and(|end| end <= &bound) {
            anyhow::bail!("invalid pubkey history window for {}", row.agent_id);
        }
        if previous_bound.as_ref().is_some_and(|prior| &bound < prior) {
            anyhow::bail!(
                "pubkey history versions are not chronological for {}",
                row.agent_id
            );
        }
        if let Some(prior_end) = previous_end.as_ref() {
            match prior_end {
                None => anyhow::bail!(
                    "ambiguous pubkey history: an open window precedes another version for {}",
                    row.agent_id
                ),
                Some(prior_end) if prior_end > &bound => anyhow::bail!(
                    "ambiguous overlapping pubkey history windows for {}",
                    row.agent_id
                ),
                Some(_) => {}
            }
        }
        let eligible_from = bound
            .checked_sub_signed(skew)
            .context("pubkey history lower eligibility bound overflow")?;
        let eligible_until = end
            .as_ref()
            .map(|end| {
                end.checked_add_signed(skew)
                    .context("pubkey history upper eligibility bound overflow")
            })
            .transpose()?;
        if row.revoked_at.is_some() {
            // NHI-P0-2: a revoked key is NEVER returned as an eligible
            // candidate for minting new `agent_attested` writes (even if the
            // attacker backdates `created_at` before `revoked_at` or
            // `compromised_from`).
            revoked_keys.push(row);
        } else if eligible_from <= at && eligible_until.as_ref().is_none_or(|end| &at < end) {
            active_candidates.push(row);
        }
        previous_bound = Some(bound);
        previous_end = Some(end);
    }
    Ok(SelectedAttestationKeys {
        active_candidates,
        revoked_keys,
    })
}
