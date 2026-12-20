// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Configurable `[corroboration]` TOML section and environment-variable policy
//! for `#10646` `G-03b` (multi-writer / distinct-model corroboration gate +
//! non-operator confidence/priority/tier write caps).
//!
//! Precedence (highest first):
//! 1. Process environment variables (`AI_MEMORY_REQUIRE_CORROBORATION`,
//!    `AI_MEMORY_CAP_NON_OPERATOR_WRITES`,
//!    `AI_MEMORY_CORROBORATION_SAME_MODEL_DISCOUNT`,
//!    `AI_MEMORY_NON_OPERATOR_MAX_CONFIDENCE`,
//!    `AI_MEMORY_NON_OPERATOR_MAX_PRIORITY`)
//! 2. Boot-seeded `[corroboration]` TOML configuration
//! 3. Compiled defaults (100% backward-compatible: `require_corroboration = 0`,
//!    `cap_non_operator_writes = false`, `same_model_family_discount = 0.5`,
//!    `non_operator_max_confidence = 0.75`, `non_operator_max_priority = 7`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::sync::{LazyLock, RwLock};

/// Env override for `[corroboration].require_corroboration` (default `0`).
pub const ENV_REQUIRE_CORROBORATION: &str = "AI_MEMORY_REQUIRE_CORROBORATION";

/// Env override for `[corroboration].cap_non_operator_writes` (default `false`).
pub const ENV_CAP_NON_OPERATOR_WRITES: &str = "AI_MEMORY_CAP_NON_OPERATOR_WRITES";

/// Env override for `[corroboration].same_model_family_discount` (default `0.5`).
pub const ENV_SAME_MODEL_FAMILY_DISCOUNT: &str = "AI_MEMORY_CORROBORATION_SAME_MODEL_DISCOUNT";

/// Env override for `[corroboration].non_operator_max_confidence` (default `0.75`).
pub const ENV_NON_OPERATOR_MAX_CONFIDENCE: &str = "AI_MEMORY_NON_OPERATOR_MAX_CONFIDENCE";

/// Env override for `[corroboration].non_operator_max_priority` (default `7`).
pub const ENV_NON_OPERATOR_MAX_PRIORITY: &str = "AI_MEMORY_NON_OPERATOR_MAX_PRIORITY";

/// Compiled default for `require_corroboration` (`0` = disabled for backward
/// compatibility with single-writer deployments; set `>= 2` to enforce).
pub use crate::store::sal_signals::DEFAULT_REQUIRE_CORROBORATION;

/// Minimum threshold used when corroboration progression is active.
pub use crate::store::sal_signals::MIN_ACTIVE_CORROBORATION_THRESHOLD;

/// Upper bound on `require_corroboration` to prevent unbounded state growth.
pub use crate::store::sal_signals::MAX_REQUIRE_CORROBORATION;

/// Compiled default for `cap_non_operator_writes` (`false` = opt-in for
/// backward compatibility with existing single-operator workflows).
pub use crate::store::sal_signals::DEFAULT_CAP_NON_OPERATOR_WRITES;

/// Compiled default weight multiplier for corroboration from an already-seen
/// model family (`0.5` prevents monoculture echo from trivially reaching
/// `Established`).
pub use crate::store::sal_signals::DEFAULT_SAME_MODEL_FAMILY_DISCOUNT;

/// Minimum allowed same-model-family discount (strictly positive or zero).
pub const MIN_SAME_MODEL_FAMILY_DISCOUNT: f64 = 0.0;

/// Maximum allowed same-model-family discount (`1.0` = no discount).
pub const MAX_SAME_MODEL_FAMILY_DISCOUNT: f64 = 1.0;

/// Compiled default confidence ceiling for non-operator `CallerProvided` writes
/// when `cap_non_operator_writes` is enabled.
pub use crate::store::sal_signals::DEFAULT_NON_OPERATOR_MAX_CONFIDENCE;

/// Compiled default priority ceiling for non-operator writes when
/// `cap_non_operator_writes` is enabled.
pub use crate::store::sal_signals::DEFAULT_NON_OPERATOR_MAX_PRIORITY;

/// Minimum valid memory priority.
pub const MIN_PRIORITY: i32 = 1;

/// Maximum valid memory priority.
pub const MAX_PRIORITY: i32 = 10;

/// `[corroboration]` TOML configuration block in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CorroborationConfig {
    /// Minimum distinct writers required for corroboration (`0` = disabled,
    /// `>= 2` = active gate). Values `1` are treated as disabled (`0`) unless
    /// corroboration is invoked explicitly.
    #[serde(default)]
    pub require_corroboration: Option<usize>,

    /// When `true`, non-operator/non-admin callers are capped on confidence,
    /// priority, and direct `tier = "long"` writes until corroborated or
    /// explicitly promoted.
    #[serde(default)]
    pub cap_non_operator_writes: Option<bool>,

    /// Weight factor in `[0.0, 1.0]` applied when a corroborating writer
    /// belongs to a model family already represented on the memory
    /// (default `0.5`).
    #[serde(default)]
    pub same_model_family_discount: Option<f64>,

    /// Maximum confidence in `[0.0, 1.0]` allowed for non-operator
    /// `CallerProvided` writes when `cap_non_operator_writes` is enabled
    /// (default `0.75`).
    #[serde(default)]
    pub non_operator_max_confidence: Option<f64>,

    /// Maximum priority in `1..=10` allowed for non-operator writes when
    /// `cap_non_operator_writes` is enabled (default `7`).
    #[serde(default)]
    pub non_operator_max_priority: Option<i32>,
}

/// Fully resolved corroboration policy (env > TOML > compiled defaults).
pub use crate::store::sal_signals::ResolvedCorroborationConfig;

/// Process-wide TOML seed updated at daemon / MCP boot. Env vars always win
/// over this seed when resolved via [`active_corroboration_config`].
static BOOT_CONFIG: LazyLock<RwLock<CorroborationConfig>> =
    LazyLock::new(|| RwLock::new(CorroborationConfig::default()));

/// Seed the process-wide `[corroboration]` TOML configuration at boot.
pub fn set_boot_corroboration_config(cfg: Option<&CorroborationConfig>) {
    let next = cfg.cloned().unwrap_or_default();
    match BOOT_CONFIG.write() {
        Ok(mut guard) => *guard = next,
        Err(poisoned) => *poisoned.into_inner() = next,
    }
}

/// Read a snapshot of the boot-seeded `[corroboration]` TOML config.
#[must_use]
pub fn boot_corroboration_config() -> CorroborationConfig {
    match BOOT_CONFIG.read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Resolve `[corroboration]` policy using `env > file > compiled defaults`.
#[must_use]
pub fn resolve_corroboration_config(
    file_cfg: Option<&CorroborationConfig>,
) -> ResolvedCorroborationConfig {
    let require_corroboration = parse_usize_str(std::env::var(ENV_REQUIRE_CORROBORATION).ok())
        .or_else(|| file_cfg.and_then(|c| c.require_corroboration))
        .unwrap_or(DEFAULT_REQUIRE_CORROBORATION)
        .min(MAX_REQUIRE_CORROBORATION);

    let cap_non_operator_writes = parse_bool_str(std::env::var(ENV_CAP_NON_OPERATOR_WRITES).ok())
        .or_else(|| file_cfg.and_then(|c| c.cap_non_operator_writes))
        .unwrap_or(DEFAULT_CAP_NON_OPERATOR_WRITES);

    let same_model_family_discount = parse_f64_in_range_str(
        std::env::var(ENV_SAME_MODEL_FAMILY_DISCOUNT).ok(),
        MIN_SAME_MODEL_FAMILY_DISCOUNT,
        MAX_SAME_MODEL_FAMILY_DISCOUNT,
    )
    .or_else(|| {
        file_cfg
            .and_then(|c| c.same_model_family_discount)
            .filter(|v| {
                v.is_finite()
                    && *v >= MIN_SAME_MODEL_FAMILY_DISCOUNT
                    && *v <= MAX_SAME_MODEL_FAMILY_DISCOUNT
            })
    })
    .unwrap_or(DEFAULT_SAME_MODEL_FAMILY_DISCOUNT);

    let non_operator_max_confidence = parse_f64_in_range_str(
        std::env::var(ENV_NON_OPERATOR_MAX_CONFIDENCE).ok(),
        0.0,
        1.0,
    )
    .or_else(|| {
        file_cfg
            .and_then(|c| c.non_operator_max_confidence)
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 1.0)
    })
    .unwrap_or(DEFAULT_NON_OPERATOR_MAX_CONFIDENCE);

    let non_operator_max_priority = parse_i32_in_range_str(
        std::env::var(ENV_NON_OPERATOR_MAX_PRIORITY).ok(),
        MIN_PRIORITY,
        MAX_PRIORITY,
    )
    .or_else(|| {
        file_cfg
            .and_then(|c| c.non_operator_max_priority)
            .filter(|v| *v >= MIN_PRIORITY && *v <= MAX_PRIORITY)
    })
    .unwrap_or(DEFAULT_NON_OPERATOR_MAX_PRIORITY);

    ResolvedCorroborationConfig {
        require_corroboration,
        cap_non_operator_writes,
        same_model_family_discount,
        non_operator_max_confidence,
        non_operator_max_priority,
    }
}

/// Resolve the currently active `[corroboration]` policy (env > boot-seeded
/// TOML > compiled defaults).
#[must_use]
pub fn active_corroboration_config() -> ResolvedCorroborationConfig {
    let seeded = boot_corroboration_config();
    resolve_corroboration_config(Some(&seeded))
}

fn parse_usize_str(raw: Option<String>) -> Option<usize> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<usize>().ok()
}

fn parse_bool_str(raw: Option<String>) -> Option<bool> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if crate::security_profile::is_truthy(trimmed) {
        Some(true)
    } else if crate::security_profile::is_falsy(trimmed) {
        Some(false)
    } else {
        None
    }
}

fn parse_f64_in_range_str(raw: Option<String>, min: f64, max: f64) -> Option<f64> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= min && *v <= max)
}

fn parse_i32_in_range_str(raw: Option<String>, min: i32, max: i32) -> Option<i32> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .parse::<i32>()
        .ok()
        .filter(|v| *v >= min && *v <= max)
}
