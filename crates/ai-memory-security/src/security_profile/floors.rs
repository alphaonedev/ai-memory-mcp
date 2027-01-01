// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! House truthy/falsy grammar and per-knob hard-floor predicates for
//! `asi-hard` enforcement.

use ai_memory_core::models::security_floor_flags::SynchronousLevel;

/// A truthy env token (the affirmative half of the substrate-wide
/// `1`/`true`/`yes`/`on` convention).
///
/// #3167 — exposed crate-wide so `config::skip_config` resolves
/// `AI_MEMORY_NO_CONFIG` through the SAME grammar as every other
/// `AI_MEMORY_*` boolean knob instead of a bare presence check.
pub fn is_truthy(v: &str) -> bool {
    ai_memory_core::trust_kernel::crypto_spine_and_floors::is_truthy_env_bytes(v.as_bytes())
}

/// A falsy env token (the negative half of the substrate-wide
/// `0`/`false`/`no`/`off` convention) — the mirror of [`is_truthy`].
///
/// #3200 — the tri-state env resolvers (`resolve_compaction_enabled`,
/// the `append_only`/`lineage` ladders, `resolve_require_agent_attestation`)
/// used a narrow `== "0" || eq_ignore_ascii_case("false")` arm that silently
/// dropped `no`/`off`, the falsy sibling of the narrow truthy grammar. Both
/// arms now resolve through THIS module's one grammar.
pub fn is_falsy(v: &str) -> bool {
    ai_memory_core::trust_kernel::crypto_spine_and_floors::is_falsy_env_bytes(v.as_bytes())
}

/// #3124 — `AI_MEMORY_UNSTAMPED_MUTATION` floor: whatever the LIVE resolver
/// ([`crate::identity::owner_stamp::UnstampedMutationMode::parse`]) resolves to
/// `refuse` clears it. `warn` and a blank value (resolved as unset → `warn`)
/// are below it. An unrecognised token is refused at boot by
/// [`crate::identity::owner_stamp::validate_boot_token`] in EVERY posture, so
/// this floor never has to judge one. Delegating to the live grammar is the NB1
/// lesson: a re-derived grammar can false-refuse a boot the gate honours.
pub(super) fn unstamped_mutation_meets_floor(v: &str) -> bool {
    crate::identity::owner_stamp::UnstampedMutationMode::parse(Some(v)).refuses()
}

/// `AI_MEMORY_SECRET_SCREEN_MODE` floor: only `refuse` clears it.
pub(super) fn secret_screen_meets_floor(v: &str) -> bool {
    ai_memory_core::trust_kernel::crypto_spine_and_floors::secret_screen_refuse_bytes(v.as_bytes())
}

/// `AI_MEMORY_DB_SYNCHRONOUS` floor: `FULL` or the stronger `EXTRA`. Delegates
/// to the ONE token grammar + floor definition
/// ([`crate::storage::SynchronousLevel`], #3553) so this pin, the open
/// funnels and the `doctor` surfaces cannot disagree about what `FULL` means;
/// an unrecognised token is below the floor.
pub(super) fn synchronous_meets_floor(v: &str) -> bool {
    SynchronousLevel::parse(v).is_some_and(SynchronousLevel::meets_certified_floor)
}

/// v1.0.0 #2445 — `AI_MEMORY_ALLOW_SCHEMA_AHEAD` floor: it must be UNSET (or
/// blank). This is the first PERMISSIVE knob in the table, so its floor is the
/// inverse shape of the others — "hard" means the hatch is not in force.
///
/// Without this entry an `asi-hard` deployment would still permit an older
/// binary to open and write a newer database, i.e. the hardened PROCUREMENT
/// posture would be silently weaker than the no-disable contract advertises —
/// the exact defect #2448 fixed for `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY`.
pub(super) fn schema_ahead_hatch_meets_floor(v: &str) -> bool {
    v.trim().is_empty()
}

/// #2477 — floor for the plaintext-federation-peer hatch. The SECOND
/// PERMISSIVE knob in this table (after the schema-ahead hatch), so "hard"
/// again means the hatch is NOT in force. Any non-truthy value clears the
/// floor, because [`crate::tls::plaintext_peers_allowed`] only opens on an
/// explicit truthy token — so a knob left unset, empty, or set to `0` is
/// already at the hard posture and must not refuse boot.
///
/// Without this entry an `asi-hard` deployment could still replicate
/// memory CONTENT in the clear to a non-loopback peer, i.e. the hardened
/// PROCUREMENT posture would be silently weaker than the no-disable
/// contract advertises — the exact defect #2448 fixed for
/// `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY`, one door over.
pub(super) fn plaintext_peers_hatch_meets_floor(v: &str) -> bool {
    ai_memory_core::trust_kernel::crypto_spine_and_floors::plaintext_peers_hatch_safe_bytes(
        v.as_bytes(),
    )
}

/// #3168 — `AI_MEMORY_PERMISSIONS_MODE` floor: only a token the live
/// reader ([`crate::config::AppConfig::permissions_mode_from_env_token`])
/// resolves as [`crate::config::PermissionsMode::Enforce`]. The live env
/// arm lowercases WITHOUT trimming, so `" enforce "` is NOT Enforce
/// (it falls through to config) and must not pass the floor.
pub(super) fn permissions_mode_meets_floor(v: &str) -> bool {
    matches!(
        crate::config::AppConfig::permissions_mode_from_env_token(v),
        Some(crate::config::PermissionsMode::Enforce)
    )
}

/// #3168 — `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` floor: the hatch
/// is NOT in force. Delegates to the live value-level reader so a token
/// that would not arm fail-OPEN (`yes`/`on`/`false`/`0`) cannot refuse
/// boot (NB1). Inverse of [`crate::daemon_runtime::governance_fail_open_value_enabled`].
pub(super) fn governance_fail_open_hatch_meets_floor(v: &str) -> bool {
    !crate::models::security_floor_flags::governance_fail_open_value_enabled(v)
}

/// #3201 — `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` floor: the hatch is
/// NOT in force. Inverse of the live receive-path reader
/// ([`crate::handlers::federation_signing_check::allow_unenrolled_peers_value_enabled`]).
pub(super) fn unenrolled_peers_hatch_meets_floor(v: &str) -> bool {
    !crate::models::security_floor_flags::allow_unenrolled_peers_value_enabled(v)
}

/// #3201 / #3289 — `AI_MEMORY_FED_CERT_PEER_BINDING` floor: only the
/// exact `enforce` token (case-insensitive, trimmed) meets it. A typo
/// such as `enforc` is NOT `enforce`, so `asi-hard` refuses boot
/// (fail-loud). Runtime parse is also fail-loud (`Result`) — empty /
/// unknown tokens are no longer silently Enforce.
pub(super) fn cert_peer_binding_meets_floor(v: &str) -> bool {
    v.trim().eq_ignore_ascii_case("enforce")
}

/// #3813 — floor for the two secret-FILE lax-perms hatches
/// (`AI_MEMORY_STORE_URL_FILE_ALLOW_LAX_PERMS`,
/// `AI_MEMORY_AGENT_API_KEY_FILE_ALLOW_LAX_PERMS`): the hatch is NOT in force.
/// Both live readers arm the hatch through [`is_truthy`] (the #3200 grammar),
/// so the floor is its inverse — a truthy token (which would accept a
/// group/world-readable secret file) refuses `asi-hard` boot.
pub(super) fn lax_perms_hatch_meets_floor(v: &str) -> bool {
    !is_truthy(v)
}

/// #8357 / #10719 — `AI_MEMORY_MTLS_AGENT_BINDING` floor: only a token the live
/// parser ([`crate::mtls_agent_binding::AgentBindingMode::resolve`]) resolves
/// to [`crate::mtls_agent_binding::AgentBindingMode::Enforce`] meets it. `off`,
/// `warn`, empty, and unknown tokens refuse `asi-hard` boot.
pub(super) fn mtls_agent_binding_meets_floor(v: &str) -> bool {
    matches!(
        crate::mtls_agent_binding::AgentBindingMode::resolve(Some(v), true),
        Ok(crate::mtls_agent_binding::AgentBindingMode::Enforce)
    )
}

/// `#10830` (`STD5-P1-5`) — floor for the exact-`"1"` federation attribution /
/// peer-scope bypass hatches (`AI_MEMORY_FED_TRUST_BODY_AGENT_ID`,
/// `AI_MEMORY_FED_SYNC_TRUST_PEER`): the hatch is NOT in force (`v != "1"`).
pub(super) fn exact_one_hatch_meets_floor(v: &str) -> bool {
    v != "1"
}

/// `#10830` (`STD5-P1-5`) — floor for truthy-armed escape hatches
/// (`AI_MEMORY_ALLOW_LINEAGE_REGRESSION`, `AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL`,
/// `AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS`): the hatch is NOT in force (`!is_truthy`).
pub(super) fn truthy_hatch_meets_floor(v: &str) -> bool {
    !is_truthy(v)
}

/// `#10830` (`STD5-P2-12`) — floor for `AI_MEMORY_INFERENCE_EGRESS`: must not
/// widen to `allow` / blank / unrecognised; accepts `loopback-only`,
/// `internal-only`, or `deny`.
pub(super) fn inference_egress_meets_floor(v: &str) -> bool {
    matches!(
        crate::egress::InferenceEgressMode::parse(v),
        Some(
            crate::egress::InferenceEgressMode::LoopbackOnly
                | crate::egress::InferenceEgressMode::InternalOnly
                | crate::egress::InferenceEgressMode::Deny
        )
    )
}
