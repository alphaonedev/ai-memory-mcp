// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Configurable `[corroboration]` TOML section and environment-variable policy
//! for `#10646` `G-03b` (multi-writer / distinct-model corroboration gate +
//! non-operator confidence/priority/tier write caps).
//!
//! All storage-agnostic config resolution and `BOOT_CONFIG` live in
//! `ai_memory_sal::sal_signals` (`#10830`) so SQLite and PostgreSQL share the
//! single authoritative process policy.

pub use crate::models::config_section_types::CorroborationConfig;
pub use crate::store::sal_signals::{
    DEFAULT_CAP_NON_OPERATOR_WRITES, DEFAULT_NON_OPERATOR_MAX_CONFIDENCE,
    DEFAULT_NON_OPERATOR_MAX_PRIORITY, DEFAULT_REQUIRE_CORROBORATION,
    DEFAULT_SAME_MODEL_FAMILY_DISCOUNT, ENV_CAP_NON_OPERATOR_WRITES,
    ENV_NON_OPERATOR_MAX_CONFIDENCE, ENV_NON_OPERATOR_MAX_PRIORITY, ENV_REQUIRE_CORROBORATION,
    ENV_SAME_MODEL_FAMILY_DISCOUNT, MAX_PRIORITY, MAX_REQUIRE_CORROBORATION,
    MAX_SAME_MODEL_FAMILY_DISCOUNT, MIN_ACTIVE_CORROBORATION_THRESHOLD, MIN_PRIORITY,
    MIN_SAME_MODEL_FAMILY_DISCOUNT, ResolvedCorroborationConfig, active_corroboration_config,
    boot_corroboration_config, resolve_corroboration_config, set_boot_corroboration_config,
};
