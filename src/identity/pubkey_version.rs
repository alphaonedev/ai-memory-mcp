// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L1 selectors over [`crate::models::pubkey_history::AgentPubkeyVersion`].

use anyhow::Context as _;

use crate::models::pubkey_history::AgentPubkeyVersion;

/// Select one strict-window row after validating dense, chronological,
/// non-overlapping history.
///
/// # Errors
///
/// Fails closed on malformed timestamps, non-monotonic history, or ambiguity.
pub(crate) fn select_agent_pubkey_version_at<'a>(
    versions: &'a [AgentPubkeyVersion],
    at_rfc3339: &str,
) -> anyhow::Result<Option<&'a AgentPubkeyVersion>> {
    let selected = select_agent_pubkey_versions_at_with_skew(versions, at_rfc3339, 0)?;
    if selected.len() > 1 {
        anyhow::bail!("ambiguous pubkey history: multiple keys cover the signed timestamp");
    }
    Ok(selected.into_iter().next())
}

/// Select skew-eligible re-verification candidates from a strict ledger.
///
/// # Errors
///
/// Fails closed on malformed timestamps or invalid history windows.
pub(crate) fn select_agent_pubkey_versions_for_attestation<'a>(
    versions: &'a [AgentPubkeyVersion],
    at_rfc3339: &str,
) -> anyhow::Result<Vec<&'a AgentPubkeyVersion>> {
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
) -> anyhow::Result<Vec<&'a AgentPubkeyVersion>> {
    let at = chrono::DateTime::parse_from_rfc3339(at_rfc3339)
        .with_context(|| "parsing signed envelope timestamp for pubkey-history lookup")?;
    let skew = chrono::Duration::seconds(skew_secs);
    let mut previous_bound: Option<chrono::DateTime<chrono::FixedOffset>> = None;
    let mut previous_end: Option<Option<chrono::DateTime<chrono::FixedOffset>>> = None;
    let mut selected = Vec::new();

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
        if eligible_from <= at && eligible_until.as_ref().is_none_or(|end| &at < end) {
            selected.push(row);
        }
        previous_bound = Some(bound);
        previous_end = Some(end);
    }
    Ok(selected)
}
