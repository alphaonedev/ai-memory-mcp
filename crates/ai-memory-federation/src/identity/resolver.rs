// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation identity resolution.
//!
//! Resolves the `sender_agent_id` a federation node signs and presents
//! itself as on the wire. Historically this was hardcoded at the daemon
//! bootstrap as `format!("host:{}", gethostname())`, coupling federation
//! identity to the OS hostname. That is unworkable for fleets that need
//! stable, trust-domain-scoped, rotatable identities (see ADR-001).
//!
//! This module makes the identity resolvable from explicit operator
//! configuration or the environment, **defaulting to the historical
//! `host:<hostname>` form** so existing single- and multi-node
//! deployments are byte-for-byte unaffected until they opt in.

#[cfg(test)]
use crate::identity::node_id::hostname_component;
/// Re-exported from L1 [`crate::identity::node_id`].
pub use crate::identity::node_id::{
    FED_IDENTITY_ENV, HOSTNAME_IDENTITY_PREFIX, UNKNOWN_HOSTNAME_FALLBACK,
    default_hostname_identity, local_node_identity, resolve_federation_identity,
};
#[cfg(test)]
use std::ffi::OsStr;

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    /// Serialises the process-global env mutation across the env-var
    /// tests in this module (mirrors the lock discipline used by
    /// `federation::signing` and `governance::audit` tests).
    fn fed_identity_env_lock() -> &'static std::sync::Mutex<()> {
        static M: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        M.get_or_init(|| std::sync::Mutex::new(()))
    }

    struct EnvGuard {
        prior: Option<String>,
    }
    impl EnvGuard {
        fn set(value: &str) -> Self {
            let prior = std::env::var(FED_IDENTITY_ENV).ok();
            // SAFETY: process-wide env mutation serialised behind
            // `fed_identity_env_lock()` so concurrent tests cannot
            // observe a half-written override.
            unsafe { std::env::set_var(FED_IDENTITY_ENV, value) };
            Self { prior }
        }
        fn cleared() -> Self {
            let prior = std::env::var(FED_IDENTITY_ENV).ok();
            unsafe { std::env::remove_var(FED_IDENTITY_ENV) };
            Self { prior }
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prior {
                Some(v) => unsafe { std::env::set_var(FED_IDENTITY_ENV, v) },
                None => unsafe { std::env::remove_var(FED_IDENTITY_ENV) },
            }
        }
    }

    #[test]
    fn default_matches_legacy_hostname_expression() {
        let _g = fed_identity_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::cleared();
        // The exact expression daemon_runtime used before this module.
        let legacy = format!("host:{}", gethostname::gethostname().to_string_lossy());
        assert_eq!(resolve_federation_identity(None), legacy);
        assert_eq!(default_hostname_identity(), legacy);
    }

    #[test]
    fn env_override_takes_precedence_over_config_and_default() {
        let _g = fed_identity_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::set("spiffe://fleet/region/nyc/node-7");
        assert_eq!(
            resolve_federation_identity(Some("config-identity")),
            "spiffe://fleet/region/nyc/node-7"
        );
    }

    #[test]
    fn blank_env_is_skipped_in_favour_of_config() {
        let _g = fed_identity_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::set("   ");
        assert_eq!(
            resolve_federation_identity(Some("config-identity")),
            "config-identity"
        );
    }

    #[test]
    fn config_used_when_env_absent() {
        let _g = fed_identity_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::cleared();
        assert_eq!(
            resolve_federation_identity(Some("  region/sfo/node-3  ")),
            "region/sfo/node-3"
        );
    }

    #[test]
    fn blank_config_falls_through_to_hostname_default() {
        let _g = fed_identity_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::cleared();
        let resolved = resolve_federation_identity(Some("   "));
        assert!(resolved.starts_with(HOSTNAME_IDENTITY_PREFIX));
        assert_eq!(resolved, default_hostname_identity());
    }

    #[test]
    fn env_value_is_trimmed() {
        let _g = fed_identity_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::set("  trimmed-id  ");
        assert_eq!(resolve_federation_identity(None), "trimmed-id");
    }

    #[test]
    fn hostname_component_falls_back_when_empty() {
        assert_eq!(
            hostname_component(OsStr::new("   ")),
            UNKNOWN_HOSTNAME_FALLBACK
        );
        assert_eq!(hostname_component(OsStr::new("host-a")), "host-a");
    }
}
