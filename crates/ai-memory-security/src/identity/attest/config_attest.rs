// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10836` — `[security].require_agent_attestation` `config.toml` backing and
//! precedence resolvers (`AI_MEMORY_REQUIRE_AGENT_ATTESTATION` env / `asi-hard`
//! pin > `config.toml` > surface-scoped compiled default).

use super::WriteSurface;

/// I/O-free parse core for [`super::require_agent_attestation_for`] with
/// `[security].require_agent_attestation` `config.toml` backing (#1985, #10836).
///
/// Exact precedence:
/// 1. Explicit `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` env value (including
///    `asi-hard` `=1` pin): `0`/`false` → permissive on every surface;
///    truthy (`1`/`true`/`yes`/`on`) → required on every surface;
///    unrecognized token → surface-scoped compiled default (fail-closed on
///    `HttpDirect`, permissive on `Mcp`/`Cli`).
/// 2. Unset env + `config.toml` `[security].require_agent_attestation = Some(b)`
///    → `b` on every surface (`HttpDirect`, `Mcp`, `Cli`).
/// 3. Compiled surface-scoped default (`true` on `HttpDirect`, `false` on
///    `Mcp`/`Cli`).
#[must_use]
pub(crate) fn resolve_require_agent_attestation_with_config(
    env_value: Option<&str>,
    config_value: Option<bool>,
    surface: WriteSurface,
) -> bool {
    match env_value {
        Some(v) if v == "0" || v.eq_ignore_ascii_case("false") => false,
        Some(v) if crate::security_profile::is_truthy(v) => true,
        Some(_) => matches!(surface, WriteSurface::HttpDirect),
        None => config_value.unwrap_or(matches!(surface, WriteSurface::HttpDirect)),
    }
}

/// I/O-free parse core for [`super::global_strict_attestation_enabled`] with
/// `[security].require_agent_attestation` `config.toml` backing (#3014, #10836).
///
/// Explicit env value (including `asi-hard` `=1` pin) wins over `config.toml`;
/// unset env falls through to `[security].require_agent_attestation`, then
/// compiled default `false`.
#[must_use]
pub(crate) fn resolve_global_strict_attestation_with_config(
    env_value: Option<&str>,
    config_value: Option<bool>,
) -> bool {
    match env_value {
        Some(v) if v == "0" || v.eq_ignore_ascii_case("false") => false,
        Some(v) if crate::security_profile::is_truthy(v) => true,
        Some(_) => false,
        None => config_value.unwrap_or(false),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        ENV_REQUIRE_AGENT_ATTESTATION, WriteSurface, global_strict_attestation_enabled,
        require_agent_attestation_for,
    };
    use crate::config::{AppConfig, SecurityConfig};
    use crate::effective_policy::{EffectivePolicy, EnvSnapshot, with_effective_policy};
    use crate::security_profile::ENV_SECURITY_PROFILE;
    use WriteSurface::{Cli, HttpDirect, Mcp};

    /// #10836 — `[security].require_agent_attestation` config.toml backing and full
    /// precedence matrix:
    /// `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` env (including `asi-hard` pin `=1`)
    /// > `config.toml` `[security].require_agent_attestation`
    /// > compiled surface-scoped default (`true` on HttpDirect, `false` on Mcp/Cli).
    #[test]
    fn config_toml_require_agent_attestation_precedence_matrix_10836() {
        let parse_cfg = |toml_src: &str| -> AppConfig {
            let doc: toml::Value = toml::from_str(toml_src).expect("valid TOML");
            assert!(
                crate::config::unknown_keys::find_unknown_keys(&doc).is_empty(),
                "TOML must pass unknown-keys gate: {toml_src}"
            );
            toml::from_str(toml_src).expect("parse AppConfig")
        };

        // 1. Default (no config.toml key, no env) -> surface-scoped compiled default.
        let p_default = EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::default())
            .expect("resolve default");
        with_effective_policy(p_default, || {
            assert!(require_agent_attestation_for(HttpDirect));
            assert!(!require_agent_attestation_for(Mcp));
            assert!(!require_agent_attestation_for(Cli));
            assert!(!global_strict_attestation_enabled());
        });

        // 2. config.toml `[security].require_agent_attestation = true`, env unset
        //    -> strict on EVERY surface (Mcp, Cli, HttpDirect) + global_strict = true.
        let cfg_true = parse_cfg("[security]\nrequire_agent_attestation = true\n");
        assert_eq!(
            cfg_true
                .security
                .as_ref()
                .and_then(|s| s.require_agent_attestation),
            Some(true)
        );
        let p_cfg_true =
            EffectivePolicy::resolve(&cfg_true, &EnvSnapshot::default()).expect("resolve cfg_true");
        with_effective_policy(p_cfg_true, || {
            assert!(require_agent_attestation_for(HttpDirect));
            assert!(require_agent_attestation_for(Mcp));
            assert!(require_agent_attestation_for(Cli));
            assert!(global_strict_attestation_enabled());
        });

        // 3. config.toml `[security].require_agent_attestation = false`, env unset
        //    -> permissive on EVERY surface (including HttpDirect).
        let cfg_false = parse_cfg("[security]\nrequire_agent_attestation = false\n");
        let p_cfg_false = EffectivePolicy::resolve(&cfg_false, &EnvSnapshot::default())
            .expect("resolve cfg_false");
        with_effective_policy(p_cfg_false, || {
            assert!(!require_agent_attestation_for(HttpDirect));
            assert!(!require_agent_attestation_for(Mcp));
            assert!(!require_agent_attestation_for(Cli));
            assert!(!global_strict_attestation_enabled());
        });

        // 4. Explicit env `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` beats config.toml = true (outside asi-hard).
        let p_env_zero = EffectivePolicy::resolve(
            &cfg_true,
            &EnvSnapshot::from_pairs([(ENV_REQUIRE_AGENT_ATTESTATION, "0")]),
        )
        .expect("resolve env=0 over cfg=true");
        with_effective_policy(p_env_zero, || {
            assert!(!require_agent_attestation_for(HttpDirect));
            assert!(!require_agent_attestation_for(Mcp));
            assert!(!require_agent_attestation_for(Cli));
            assert!(!global_strict_attestation_enabled());
        });

        // 5. Explicit env `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` beats config.toml = false.
        let p_env_one = EffectivePolicy::resolve(
            &cfg_false,
            &EnvSnapshot::from_pairs([(ENV_REQUIRE_AGENT_ATTESTATION, "1")]),
        )
        .expect("resolve env=1 over cfg=false");
        with_effective_policy(p_env_one, || {
            assert!(require_agent_attestation_for(HttpDirect));
            assert!(require_agent_attestation_for(Mcp));
            assert!(require_agent_attestation_for(Cli));
            assert!(global_strict_attestation_enabled());
        });

        // 6. Under `asi-hard`, the `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` pin ALWAYS
        //    dominates `config.toml = false` when env is unset.
        let cfg_false_struct = AppConfig {
            security: Some(SecurityConfig {
                require_agent_attestation: Some(false),
                ..SecurityConfig::default()
            }),
            ..AppConfig::default()
        };
        let p_asi_hard = EffectivePolicy::resolve(
            &cfg_false_struct,
            &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
        )
        .expect("resolve asi-hard over cfg=false");
        with_effective_policy(p_asi_hard, || {
            assert!(require_agent_attestation_for(HttpDirect));
            assert!(require_agent_attestation_for(Mcp));
            assert!(require_agent_attestation_for(Cli));
            assert!(global_strict_attestation_enabled());
        });

        // 7. Under `asi-hard`, explicit env `=0` still refuses boot (no-disable floor).
        let err = EffectivePolicy::resolve(
            &cfg_true,
            &EnvSnapshot::from_pairs([
                (ENV_SECURITY_PROFILE, "asi-hard"),
                (ENV_REQUIRE_AGENT_ATTESTATION, "0"),
            ]),
        );
        assert!(
            err.is_err(),
            "asi-hard must refuse explicit AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0"
        );
    }
}
