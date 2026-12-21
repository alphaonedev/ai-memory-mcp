// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Model-family normalization, corroboration input validation, and weighted
//! [`CorroborationRecord`] state-machine scoring.

use super::config::{
    self, DEFAULT_SAME_MODEL_FAMILY_DISCOUNT, MAX_REQUIRE_CORROBORATION,
    MIN_ACTIVE_CORROBORATION_THRESHOLD, ResolvedCorroborationConfig,
};
use crate::store::sal_signals::{
    CORROBORATION_METADATA_KEY, CorroborationEntry, CorroborationError, CorroborationRecord,
    CorroborationStatus, FULL_CORROBORATION_WEIGHT, MAX_CORROBORATION_ENTRIES,
    MIN_DISTINCT_MODEL_FAMILIES_FOR_ESTABLISHED, MODEL_FAMILY_METADATA_KEY, parse_model_family,
};
use serde_json::Value;

/// Tolerance used when comparing floating-point corroboration weights against
/// integer thresholds (never `==`-compare floats, per PERF-25).
const WEIGHT_EPSILON: f64 = 1e-9;

/// Best-effort normalization for already-persisted `metadata.model_family`
/// values (malformed or oversized metadata values yield `None` rather than
/// failing unrelated reads).
#[must_use]
pub fn normalize_model_family(raw: &str) -> Option<String> {
    parse_model_family(Some(raw)).ok().flatten()
}

impl CorroborationRecord {
    /// Construct the initial `Asserted` corroboration record for a newly
    /// created memory.
    #[must_use]
    pub fn initial(
        author_id: Option<&str>,
        author_model_family: Option<&str>,
        required_corroboration: usize,
        same_model_family_discount: f64,
    ) -> Self {
        let required = required_corroboration.clamp(
            MIN_ACTIVE_CORROBORATION_THRESHOLD,
            MAX_REQUIRE_CORROBORATION,
        );
        let discount = sanitize_discount(same_model_family_discount);
        let mut distinct_writers = Vec::new();
        let mut effective_weight = 0.0;
        if let Some(author) = author_id.map(str::trim).filter(|s| !s.is_empty()) {
            distinct_writers.push(author.to_string());
            effective_weight = FULL_CORROBORATION_WEIGHT;
        }
        let mut distinct_model_families = Vec::new();
        if let Some(mf) = author_model_family.and_then(normalize_model_family) {
            distinct_model_families.push(mf);
        }
        Self {
            status: CorroborationStatus::Asserted,
            distinct_writers,
            distinct_model_families,
            required_corroboration: required,
            effective_weight,
            same_model_family_discount: discount,
            operator_endorsed: false,
            corroborations: Vec::new(),
        }
    }

    /// Reconstruct an existing [`CorroborationRecord`] from `metadata`, or
    /// bootstrap one from the row's author (`metadata.agent_id`) and
    /// `metadata.model_family` if the row was written before corroboration was
    /// enabled.
    #[must_use]
    pub fn from_metadata_or_bootstrap(
        metadata: &Value,
        policy: ResolvedCorroborationConfig,
    ) -> Self {
        let author = metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let author_model = metadata
            .get(MODEL_FAMILY_METADATA_KEY)
            .and_then(Value::as_str)
            .and_then(normalize_model_family);

        let parsed = metadata
            .get(CORROBORATION_METADATA_KEY)
            .and_then(|v| serde_json::from_value::<Self>(v.clone()).ok());

        let mut record = match parsed {
            Some(mut existing) => {
                existing.required_corroboration = existing
                    .required_corroboration
                    .max(policy.effective_threshold())
                    .clamp(
                        MIN_ACTIVE_CORROBORATION_THRESHOLD,
                        MAX_REQUIRE_CORROBORATION,
                    );
                existing.same_model_family_discount =
                    sanitize_discount(policy.same_model_family_discount);
                if !existing.effective_weight.is_finite() || existing.effective_weight < 0.0 {
                    existing.effective_weight = 0.0;
                }
                existing
            }
            None => Self::initial(
                author,
                author_model.as_deref(),
                policy.effective_threshold(),
                policy.same_model_family_discount,
            ),
        };

        // Ensure original author is always represented in `distinct_writers`
        // so self-corroboration cannot bypass via a partial record.
        if let Some(a) = author
            && !record.distinct_writers.iter().any(|w| w == a)
        {
            record.distinct_writers.insert(0, a.to_string());
            if record.effective_weight < FULL_CORROBORATION_WEIGHT {
                record.effective_weight += FULL_CORROBORATION_WEIGHT;
            }
        }
        if let Some(mf) = author_model
            && !record.distinct_model_families.iter().any(|m| m == &mf)
        {
            record.distinct_model_families.insert(0, mf);
        }
        record
    }

    /// Apply one corroboration attempt to this record, returning the previous
    /// and new status.
    ///
    /// # Errors
    ///
    /// * [`CorroborationError::SelfCorroboration`] if `writer_id` matches the
    ///   original author.
    /// * [`CorroborationError::DuplicateCorroboration`] if `writer_id` is
    ///   already in `distinct_writers`.
    /// * [`CorroborationError::LimitReached`] if [`MAX_CORROBORATION_ENTRIES`]
    ///   is already stored.
    pub fn apply(
        &mut self,
        author_id: Option<&str>,
        writer_id: &str,
        normalized_model_family: Option<String>,
        evidence: Option<String>,
        source_memory_id: Option<String>,
        operator_endorsed: bool,
        corroborated_at: String,
    ) -> Result<(CorroborationStatus, CorroborationStatus), CorroborationError> {
        if let Some(author) = author_id.map(str::trim).filter(|s| !s.is_empty())
            && author == writer_id
        {
            return Err(CorroborationError::SelfCorroboration);
        }
        if self.distinct_writers.iter().any(|w| w == writer_id) {
            return Err(CorroborationError::DuplicateCorroboration);
        }
        if self.corroborations.len() >= MAX_CORROBORATION_ENTRIES {
            return Err(CorroborationError::LimitReached);
        }

        let previous_status = self.status;
        let discount = sanitize_discount(self.same_model_family_discount);
        let weight = if operator_endorsed {
            if let Some(ref mf) = normalized_model_family
                && !self.distinct_model_families.iter().any(|m| m == mf)
            {
                self.distinct_model_families.push(mf.clone());
            }
            FULL_CORROBORATION_WEIGHT
        } else if let Some(ref mf) = normalized_model_family {
            if self.distinct_model_families.iter().any(|m| m == mf) {
                discount
            } else {
                self.distinct_model_families.push(mf.clone());
                FULL_CORROBORATION_WEIGHT
            }
        } else {
            FULL_CORROBORATION_WEIGHT
        };

        self.distinct_writers.push(writer_id.to_string());
        self.effective_weight = round_weight(self.effective_weight + weight);
        if operator_endorsed {
            self.operator_endorsed = true;
        }
        self.corroborations.push(CorroborationEntry {
            writer_id: writer_id.to_string(),
            model_family: normalized_model_family,
            weight,
            operator_endorsed,
            evidence,
            source_memory_id,
            corroborated_at,
        });

        let computed = compute_status(self);
        // Monotonicity: corroboration status never regresses.
        self.status = self.status.max(computed);
        Ok((previous_status, self.status))
    }
}

fn sanitize_discount(discount: f64) -> f64 {
    if discount.is_finite() {
        discount.clamp(
            config::MIN_SAME_MODEL_FAMILY_DISCOUNT,
            config::MAX_SAME_MODEL_FAMILY_DISCOUNT,
        )
    } else {
        DEFAULT_SAME_MODEL_FAMILY_DISCOUNT
    }
}

fn round_weight(weight: f64) -> f64 {
    if !weight.is_finite() || weight < 0.0 {
        return 0.0;
    }
    (weight * crate::SCORE_DISPLAY_ROUND_FACTOR).round() / crate::SCORE_DISPLAY_ROUND_FACTOR
}

fn compute_status(record: &CorroborationRecord) -> CorroborationStatus {
    let required = record.required_corroboration.clamp(
        MIN_ACTIVE_CORROBORATION_THRESHOLD,
        MAX_REQUIRE_CORROBORATION,
    );
    let required_u32 = u32::try_from(required).unwrap_or(u32::MAX);
    let required_weight = f64::from(required_u32);

    if record.operator_endorsed {
        return CorroborationStatus::Established;
    }
    if record.distinct_writers.len() >= required
        && record.distinct_model_families.len() >= MIN_DISTINCT_MODEL_FAMILIES_FOR_ESTABLISHED
        && record.effective_weight + WEIGHT_EPSILON >= required_weight
    {
        return CorroborationStatus::Established;
    }
    if record.distinct_writers.len() >= required {
        return CorroborationStatus::Corroborated;
    }
    CorroborationStatus::Asserted
}
